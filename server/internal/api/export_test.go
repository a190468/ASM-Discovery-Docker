package api

import (
	"net/http"
	"testing"
)

func TestExportAudit(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	const url = "/api/networks/net_default/export"
	if rec := env.do(http.MethodPost, url, `{"kind":"devices","format":"excel","count":3}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, url, `{"kind":"devices","format":"excel","count":3}`, withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	for _, bad := range []string{`{"kind":"x","format":"excel"}`, `{"kind":"devices","format":"pdf"}`, `nada`} {
		if rec := env.do(http.MethodPost, url, bad, withCookie(c)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", bad, rec.Code)
		}
	}
	if rec := env.do(http.MethodPost, url, `{"kind":"devices","format":"excel","count":3}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("exportar: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, url, `{"kind":"history","format":"standard","count":2,"device":"d1"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("histórico: %d", rec.Code)
	}
	var n int
	if err := env.db.QueryRowContext(t.Context(),
		`SELECT COUNT(*) FROM audit_log WHERE action = 'csv.export' AND network_id = 'net_default'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("auditoria: %d %v", n, err)
	}
	if rec := env.do(http.MethodPost, "/api/networks/outra/export", `{"kind":"devices","format":"excel"}`, withCookie(c)); rec.Code == http.StatusNoContent {
		t.Fatalf("rede sem acesso: %d", rec.Code)
	}
}
