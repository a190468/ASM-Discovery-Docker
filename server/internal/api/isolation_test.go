package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

func TestIsolationAPI(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	got := decode[inventory.IsolationView](t, env.do(http.MethodGet, "/api/networks/net_default/isolation", "", withCookie(c)))
	if got.Targets == 0 || got.Last == nil || got.Last.Result != inventory.IsolationIsolated || got.Detect.State != inventory.GuestStateOther || got.NA != nil {
		t.Fatalf("tela: %+v", got)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/isolation/test", `{"guest_name":"Visitas"}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("testar sem agente: %d %s", rec.Code, rec.Body.String())
	}
	long := `{"guest_name":"` + strings.Repeat("x", 200) + `"}`
	if rec := env.do(http.MethodPost, "/api/networks/net_default/isolation/test", long, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("nome longo: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/isolation/not-applicable", `{"reason":"sem visitas"}`, withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/isolation/not-applicable", `{"reason":"sem visitas"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("não se aplica: %d %s", rec.Code, rec.Body.String())
	}
	got = decode[inventory.IsolationView](t, env.do(http.MethodGet, "/api/networks/net_default/isolation", "", withCookie(c)))
	if got.NA == nil || got.NA.Reason != "sem visitas" || got.NA.By != "admin" {
		t.Fatalf("não se aplica: %+v", got.NA)
	}
}
