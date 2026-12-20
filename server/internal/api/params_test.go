package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/params"
)

func TestParams(t *testing.T) {
	ctx := context.Background()
	env := newAPI(t, true)
	prm, err := params.Open(ctx, env.db)
	if err != nil {
		t.Fatal(err)
	}
	env.h = NewRouter(Options{UI: fstest.MapFS{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: env.auth,
		Inventory: env.inv, Broker: control.NewBroker(), Params: prm})
	owner := env.login("admin", adminPass)

	got := decode[map[string]any](t, env.do(http.MethodGet, "/api/params", "", withCookie(owner)))
	if got["idle_minutes"] != 30.0 || got["scan_interval_minutes"] != 10.0 || got["can_manage"] != true {
		t.Fatalf("padrão: %+v", got)
	}
	if rec := env.do(http.MethodPut, "/api/params", `{"idle_minutes":15,"scan_interval_minutes":60}`, withCookie(owner)); rec.Code != http.StatusOK {
		t.Fatalf("gravar: %d %s", rec.Code, rec.Body.String())
	}
	if prm.Get() != (params.Params{IdleMinutes: 15, ScanIntervalMinutes: 60}) || env.auth.Idle() != 15*time.Minute {
		t.Fatalf("em vigor: %+v, sessão %s", prm.Get(), env.auth.Idle())
	}
	for _, body := range []string{`{"idle_minutes":1,"scan_interval_minutes":10}`, `{"idle_minutes":30,"scan_interval_minutes":2000}`, `x`} {
		if rec := env.do(http.MethodPut, "/api/params", body, withCookie(owner)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'params.update'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auditoria: %d %v", n, err)
	}

	// Quem não é dono lê, mas não muda.
	if _, err := env.auth.CreateAdmin(ctx, "tec", "senha-do-tecnico-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0 WHERE username = 'tec'`); err != nil {
		t.Fatal(err)
	}
	tec := env.login("tec", "senha-do-tecnico-1")
	tg := decode[map[string]any](t, env.do(http.MethodGet, "/api/params", "", withCookie(tec)))
	if tg["idle_minutes"] != 15.0 || tg["can_manage"] != false {
		t.Fatalf("técnico: %+v", tg)
	}
	if rec := env.do(http.MethodPut, "/api/params", `{"idle_minutes":20,"scan_interval_minutes":10}`, withCookie(tec)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico gravou: %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/params", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
}
