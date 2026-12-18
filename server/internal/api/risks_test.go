package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestRisksViewAndConsent(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)

	v := decode[inventory.RiskView](t, env.do(http.MethodGet, "/api/networks/net_default/risks", "", withCookie(c)))
	if v.Consent != "" || v.Findings == nil || v.Counts["high"] != 0 {
		t.Fatalf("view inicial: %+v", v)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/risks/check", `{}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("verificar sem agente: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/risks/internet-consent", `{}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("sem allow: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/risks/internet-consent", `{"allow":true}`, withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/risks/internet-consent", `{"allow":true}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("consentir: %d %s", rec.Code, rec.Body.String())
	}
	v = decode[inventory.RiskView](t, env.do(http.MethodGet, "/api/networks/net_default/risks", "", withCookie(c)))
	if v.Consent != "1" {
		t.Fatalf("consentimento: %q", v.Consent)
	}
	var n int
	_ = env.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action = 'risk.internet_consent'`).Scan(&n)
	if n != 1 {
		t.Fatalf("auditoria: %d", n)
	}
}

// Technician verifica, mas não decide sobre mandar o IP público para fora.
func TestInternetConsentAdminOnly(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	if _, err := env.auth.CreateAdmin(ctx, "tec", "senha-do-tecnico-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician', granted_at = ?
		WHERE user_id = (SELECT id FROM users WHERE username = 'tec')`, store.FormatTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	c := env.login("tec", "senha-do-tecnico-1")
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	for _, a := range me.Networks[0].Can {
		if a == "internet.consent" {
			t.Fatal("technician não deveria consentir")
		}
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/risks/internet-consent", `{"allow":true}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("technician consentindo: %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/risks", "", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("technician vendo: %d", rec.Code)
	}
}
