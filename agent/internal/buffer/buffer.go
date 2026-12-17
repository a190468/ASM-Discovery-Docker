// Package buffer guarda os resultados do agente até o servidor confirmar (ACK).
//
// O buffer é um banco SQLite (modernc.org/sqlite, sem CGO) no volume do agente,
// em modo WAL com synchronous=FULL: um resultado gravado sobrevive a queda de
// energia. Cada resultado só é apagado depois do ACK do servidor, então uma
// queda do link ou um reinício do agente não perde nada (ARCHITECTURE.md §3.2).
//
// Limites: idade máxima e tamanho total. Ao estourar, os mais antigos são
// descartados na mesma transação da gravação, e a perda é contada em `dropped`,
// que também fica no banco e sobrevive a reinícios.
package buffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // driver "sqlite", puro Go

	"github.com/a190468/asm-discovery-docker/proto"
)

// Limites padrão (ARCHITECTURE.md §6.6: 7 dias ou 200 MB).
const (
	DefaultMaxAge   = 7 * 24 * time.Hour
	DefaultMaxBytes = 200 << 20
	// pageSize é quantos resultados ForEachPending lê por vez: o reenvio após
	// uma queda longa não carrega o buffer inteiro na memória.
	pageSize = 64
)

// bg é o contexto das operações curtas do buffer (gravação local, sem rede).
var bg = context.Background()

// FileName é o nome do banco dentro do diretório de dados do agente.
const FileName = "buffer.db"

const schema = `
CREATE TABLE IF NOT EXISTS results (
	seq        INTEGER PRIMARY KEY AUTOINCREMENT,
	result_id  TEXT    NOT NULL UNIQUE,
	created_ms INTEGER NOT NULL,
	size       INTEGER NOT NULL,
	envelope   BLOB    NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
);
INSERT OR IGNORE INTO meta(key, value) VALUES ('dropped', 0);
`

// Options configura o Store.
type Options struct {
	MaxAge   time.Duration
	MaxBytes int64
	Now      func() time.Time
}

// Store é o buffer persistente. Seguro para uso concorrente.
type Store struct {
	db   *sql.DB
	opts Options
}

// Open abre (ou cria) o banco em path e aplica os limites ao que sobrou da
// execução anterior.
func Open(path string, o Options) (*Store, error) {
	if o.MaxAge <= 0 {
		o.MaxAge = DefaultMaxAge
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("criar diretório do buffer: %w", err)
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)" +
		"&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Uma conexão só: o SQLite serializa escritas de qualquer forma, e assim
	// as transações de Put/Ack nunca disputam lock entre si.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(bg, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("abrir buffer %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, opts: o}
	if err := s.tx(func(tx *sql.Tx) error { return s.enforceLimits(tx) }); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close fecha o banco.
func (s *Store) Close() error { return s.db.Close() }

// Put grava um envelope RESULT. O result_id do payload identifica o item no
// ACK; gravar de novo o mesmo result_id não duplica.
func (s *Store) Put(e *proto.Envelope) error {
	var r proto.Result
	if err := e.DecodePayload(&r); err != nil {
		return err
	}
	if r.ResultID == "" || len(r.ResultID) > 128 {
		return fmt.Errorf("result_id inválido %q", r.ResultID)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(bg, `INSERT OR IGNORE INTO results(result_id, created_ms, size, envelope) VALUES (?, ?, ?, ?)`,
			r.ResultID, s.opts.Now().UnixMilli(), len(data), data); err != nil {
			return err
		}
		return s.enforceLimits(tx)
	})
}

// ForEachPending chama fn para cada resultado sem ACK, na ordem de gravação,
// lendo em páginas. Se fn devolver erro, a iteração para com esse erro.
// Registros ilegíveis são apagados e contados como perda.
func (s *Store) ForEachPending(ctx context.Context, fn func(*proto.Envelope) error) error {
	var last int64
	for {
		type row struct {
			seq  int64
			data []byte
		}
		var page []row
		rows, err := s.db.QueryContext(ctx, `SELECT seq, envelope FROM results WHERE seq > ? ORDER BY seq LIMIT ?`, last, pageSize)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.seq, &r.data); err != nil {
				_ = rows.Close()
				return err
			}
			page = append(page, r)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, r := range page {
			last = r.seq
			var e proto.Envelope
			if err := json.Unmarshal(r.data, &e); err != nil {
				if err := s.dropSeq(r.seq); err != nil {
					return err
				}
				continue
			}
			if err := fn(&e); err != nil {
				return err
			}
		}
	}
}

// Ack remove do buffer os resultados confirmados pelo servidor.
func (s *Store) Ack(resultIDs []string) error {
	if len(resultIDs) == 0 {
		return nil
	}
	return s.tx(func(tx *sql.Tx) error {
		for _, id := range resultIDs {
			if _, err := tx.ExecContext(bg, `DELETE FROM results WHERE result_id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Len é o número de resultados aguardando ACK (-1 se o banco falhar).
func (s *Store) Len() int {
	var n int
	if err := s.db.QueryRowContext(bg, `SELECT COUNT(*) FROM results`).Scan(&n); err != nil {
		return -1
	}
	return n
}

// Dropped conta resultados descartados pelos limites ou ilegíveis, desde a
// criação do buffer (persistido).
func (s *Store) Dropped() int64 {
	var n int64
	if err := s.db.QueryRowContext(bg, `SELECT value FROM meta WHERE key = 'dropped'`).Scan(&n); err != nil {
		return -1
	}
	return n
}

func (s *Store) dropSeq(seq int64) error {
	return s.tx(func(tx *sql.Tx) error {
		res, err := tx.ExecContext(bg, `DELETE FROM results WHERE seq = ?`, seq)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		return addDropped(tx, n)
	})
}

// enforceLimits descarta os mais antigos até respeitar idade e tamanho.
func (s *Store) enforceLimits(tx *sql.Tx) error {
	cut := s.opts.Now().Add(-s.opts.MaxAge).UnixMilli()
	res, err := tx.ExecContext(bg, `DELETE FROM results WHERE created_ms < ?`, cut)
	if err != nil {
		return err
	}
	dropped, _ := res.RowsAffected()

	var total int64
	if err := tx.QueryRowContext(bg, `SELECT COALESCE(SUM(size), 0) FROM results`).Scan(&total); err != nil {
		return err
	}
	if total > s.opts.MaxBytes {
		// Apaga do mais antigo para o mais novo até caber: o seq de corte é o
		// menor seq cujo total acumulado a partir do fim ainda cabe no limite.
		res, err := tx.ExecContext(bg, `
			DELETE FROM results WHERE seq IN (
				SELECT seq FROM (
					SELECT seq, SUM(size) OVER (ORDER BY seq DESC) AS tail FROM results
				) WHERE tail > ?
			)`, s.opts.MaxBytes)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		dropped += n
	}
	return addDropped(tx, dropped)
}

func addDropped(tx *sql.Tx, n int64) error {
	if n == 0 {
		return nil
	}
	_, err := tx.ExecContext(bg, `UPDATE meta SET value = value + ? WHERE key = 'dropped'`, n)
	return err
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(bg, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}
