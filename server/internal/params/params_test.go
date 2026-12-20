package params

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestDefaultsSetAndReload(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got != Defaults() {
		t.Fatalf("padrão = %+v", got)
	}
	want := Params{IdleMinutes: 15, ScanIntervalMinutes: 60}
	if err := s.Set(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got != want {
		t.Fatalf("depois de Set = %+v", got)
	}
	again, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Get(); got != want {
		t.Fatalf("reaberto = %+v", got)
	}
}

func TestLimits(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, newDB(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []Params{
		{IdleMinutes: MinIdleMinutes - 1, ScanIntervalMinutes: 10},
		{IdleMinutes: MaxIdleMinutes + 1, ScanIntervalMinutes: 10},
		{IdleMinutes: 30, ScanIntervalMinutes: MinScanIntervalMinutes - 1},
		{IdleMinutes: 30, ScanIntervalMinutes: MaxScanIntervalMinutes + 1},
	} {
		if err := s.Set(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: err = %v, quer ErrInvalid", p, err)
		}
	}
	if s.Get() != Defaults() {
		t.Fatal("valor inválido mudou os parâmetros")
	}
}

func TestBadStoredValueFallsBackToDefault(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES ('params.idle_minutes', 'abc'), ('params.scan_interval_minutes', '1')`); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get() != Defaults() {
		t.Fatalf("= %+v", s.Get())
	}
}
