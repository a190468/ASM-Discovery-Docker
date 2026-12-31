// Package store abre o banco do asm-server (SQLite em WAL, modernc.org/sqlite,
// sem CGO) e aplica as migrations versionadas em migrations/.
//
// Antes de qualquer migration (subir ou descer) num banco que já tem dados, o
// estado atual é copiado para "<banco>.v<versão>.bak" com VACUUM INTO, que gera
// uma cópia consistente mesmo com o WAL ativo (ARCHITECTURE.md §5).
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // driver "sqlite", puro Go
)

// FileName é o nome do banco dentro do diretório de dados do servidor.
const FileName = "asm.db"

//go:embed migrations/*.sql
var migrationFS embed.FS

// TimeFormat é o formato das datas gravadas: ISO 8601 UTC com milissegundos,
// que ordena como texto.
const TimeFormat = "2006-01-02T15:04:05.000Z"

// FormatTime formata t em UTC no formato do banco.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

// ParseTime lê uma data gravada com FormatTime.
func ParseTime(s string) (time.Time, error) { return time.Parse(TimeFormat, s) }

// Migration é um passo versionado do schema.
type Migration struct {
	Version int
	Name    string
	Up      string
	Down    string
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.(up|down)\.sql$`)

// Migrations devolve as migrations embutidas, em ordem de versão.
func Migrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	byVer := map[int]*Migration{}
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration com nome inválido: %s", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		body, err := fs.ReadFile(migrationFS, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		mg := byVer[v]
		if mg == nil {
			mg = &Migration{Version: v, Name: m[2]}
			byVer[v] = mg
		}
		if m[3] == "up" {
			mg.Up = string(body)
		} else {
			mg.Down = string(body)
		}
	}
	out := make([]Migration, 0, len(byVer))
	for _, m := range byVer {
		if m.Up == "" || m.Down == "" {
			return nil, fmt.Errorf("migration %04d_%s sem up ou down", m.Version, m.Name)
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migrations fora de sequência: esperava %04d, achei %04d", i+1, m.Version)
		}
	}
	return out, nil
}

// DB é o banco do servidor.
type DB struct {
	*sql.DB
	path string
}

// Open abre (ou cria) o banco em path, sem migrar. Use Migrate em seguida.
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("criar diretório do banco: %w", err)
	}
	// temp_store: o container roda com a raiz só leitura e sem /tmp. Um comando
	// que mexe em muitas linhas pediria um arquivo temporário e falharia com
	// "disk I/O error (6410)"; em memória, não depende do disco.
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)" +
		"&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Uma conexão: o SQLite serializa escritas, e a ingestão de resultados é
	// sequencial por natureza. Leituras da API concorrem pouco no Marco 1.
	db.SetMaxOpenConns(1)
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("abrir banco %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &DB{DB: db, path: path}, nil
}

// Path é o caminho do arquivo do banco.
func (d *DB) Path() string { return d.path }

// Version é a versão atual do schema (PRAGMA user_version; 0 = vazio).
func (d *DB) Version(ctx context.Context) (int, error) {
	var v int
	err := d.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v)
	return v, err
}

// Latest é a maior versão de migration embutida.
func Latest() int {
	ms, err := Migrations()
	if err != nil || len(ms) == 0 {
		return 0
	}
	return ms[len(ms)-1].Version
}

// ErrNewerSchema indica um banco criado por uma versão mais nova do servidor.
var ErrNewerSchema = errors.New("banco com schema mais novo que este binário")

// MigrateTo leva o schema até target (para cima ou para baixo), uma migration
// por transação. Devolve o caminho do backup .bak, se algum foi feito.
func (d *DB) MigrateTo(ctx context.Context, target int) (string, error) {
	ms, err := Migrations()
	if err != nil {
		return "", err
	}
	if target < 0 || target > len(ms) {
		return "", fmt.Errorf("versão alvo %d fora de 0..%d", target, len(ms))
	}
	cur, err := d.Version(ctx)
	if err != nil {
		return "", err
	}
	if cur > len(ms) {
		return "", fmt.Errorf("%w: banco v%d, binário conhece até v%d", ErrNewerSchema, cur, len(ms))
	}
	if cur == target {
		return "", nil
	}
	var bak string
	if cur > 0 {
		if bak, err = d.Backup(ctx, cur); err != nil {
			return "", fmt.Errorf("backup antes da migration: %w", err)
		}
	}
	for cur != target {
		var body string
		next := cur + 1
		if target > cur {
			body = ms[cur].Up
		} else {
			body = ms[cur-1].Down
			next = cur - 1
		}
		if err := d.apply(ctx, body, next); err != nil {
			dir := "up"
			if next < cur {
				dir = "down"
			}
			return bak, fmt.Errorf("migration %s v%d→v%d: %w", dir, cur, next, err)
		}
		cur = next
	}
	return bak, nil
}

// Migrate sobe o schema até a última versão.
func (d *DB) Migrate(ctx context.Context) (string, error) { return d.MigrateTo(ctx, Latest()) }

func (d *DB) apply(ctx context.Context, body string, version int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version = `+strconv.Itoa(version)); err != nil {
		return err
	}
	return tx.Commit()
}

// Backup copia o banco para "<banco>.v<versão>.bak" (sobrescreve um backup
// anterior da mesma versão) e devolve o caminho.
func (d *DB) Backup(ctx context.Context, version int) (string, error) {
	bak := fmt.Sprintf("%s.v%04d.bak", d.path, version)
	if err := os.Remove(bak); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := d.ExecContext(ctx, `VACUUM INTO `+quote(bak)); err != nil {
		return "", err
	}
	if err := os.Chmod(bak, 0o600); err != nil {
		return "", err
	}
	return bak, nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Tx roda fn numa transação: commit se fn devolver nil, rollback caso contrário.
func (d *DB) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
