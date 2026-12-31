package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func tables(t *testing.T, db *DB) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		out = append(out, n)
	}
	return out
}

func TestMigrationsAreSequentialWithUpAndDown(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 || Latest() != len(ms) {
		t.Fatalf("migrations = %d, Latest = %d", len(ms), Latest())
	}
}

// DoD de persistência: migrations sobem e descem, e o backup .bak é gerado.
func TestMigrateUpDownAndBackup(t *testing.T) {
	db := open(t)
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	bak, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bak != "" {
		t.Fatalf("banco vazio não precisa de backup, veio %s", bak)
	}
	if v, _ := db.Version(ctx); v != Latest() {
		t.Fatalf("versão = %d", v)
	}
	for _, want := range []string{"devices", "device_macs", "device_history", "port_states", "audit_log", "agents", "agent_scopes", "routers", "networks", "results"} {
		found := false
		for _, n := range tables(t, db) {
			found = found || n == want
		}
		if !found {
			t.Fatalf("tabela %s não criada: %v", want, tables(t, db))
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES ('marca', 'antes do down')`); err != nil {
		t.Fatal(err)
	}

	// Desce tudo: gera backup da versão atual, com os dados.
	bak, err = db.MigrateTo(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(bak, ".bak") {
		t.Fatalf("backup = %q", bak)
	}
	st, err := os.Stat(bak)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("permissão do backup = %v", st.Mode().Perm())
	}
	if n := tables(t, db); len(n) != 0 {
		t.Fatalf("down deixou tabelas: %v", n)
	}
	if v, _ := db.Version(ctx); v != 0 {
		t.Fatalf("versão após down = %d", v)
	}

	// O backup abre e tem o dado de antes.
	b, err := Open(bak)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	var val string
	if err := b.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'marca'`).Scan(&val); err != nil || val != "antes do down" {
		t.Fatalf("backup sem o dado: %q %v", val, err)
	}

	// Sobe de novo do zero.
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if v, _ := db.Version(ctx); v != Latest() {
		t.Fatalf("versão após subir de novo = %d", v)
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	db := open(t)
	if _, err := db.ExecContext(ctx, `PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("esperava ErrNewerSchema, veio %v", err)
	}
}

// Histórico, eventos de rede e auditoria não aceitam UPDATE; histórico e
// eventos também não aceitam DELETE (paridade com asset_events do v0.8.5).
func TestAppendOnlyTables(t *testing.T) {
	db := open(t)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := FormatTime(nowForTest)
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('rtr_1', 'net_default', 'aa', ?)`, now)
	mustExec(`INSERT INTO devices (id, router_id, presence_state, first_seen_at, last_seen_at) VALUES ('dev_1', 'rtr_1', 'new', ?, ?)`, now, now)
	mustExec(`INSERT INTO device_history (device_id, created_at, observed_at, origin, kind) VALUES ('dev_1', ?, ?, 'scan', 'new')`, now, now)
	mustExec(`INSERT INTO network_events (network_id, created_at, observed_at, kind) VALUES ('net_default', ?, ?, 'agent_offline')`, now, now)
	mustExec(`INSERT INTO audit_log (created_at, action) VALUES (?, 'agent.enrolled')`, now)

	for _, q := range []string{
		`UPDATE device_history SET kind = 'x'`,
		`DELETE FROM device_history`,
		`UPDATE network_events SET kind = 'x'`,
		`DELETE FROM network_events`,
		`UPDATE audit_log SET action = 'x'`,
	} {
		if _, err := db.ExecContext(ctx, q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: esperava bloqueio append-only, veio %v", q, err)
		}
	}
}

var nowForTest = mustParse("2026-12-17T10:00:00.000Z")

func mustParse(s string) time.Time {
	v, err := ParseTime(s)
	if err != nil {
		panic(err)
	}
	return v
}

// O container não tem onde gravar arquivo temporário (raiz só leitura, sem
// /tmp): com temp_store em arquivo, excluir uma rede com histórico grande falha
// com "disk I/O error (6410)".
func TestTempStoreInMemory(t *testing.T) {
	db := open(t)
	var v int
	if err := db.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&v); err != nil || v != 2 {
		t.Fatalf("temp_store = %d (%v), quer 2 (MEMORY)", v, err)
	}
}
