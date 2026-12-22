package api

import (
	"net/http"
	"strings"
	"testing"
)

// Tela de auditoria: o dono vê tudo (inclusive login), o admin de um local vê
// só as entradas desse local, o técnico não entra; filtros e CSV.
func TestAuditView(t *testing.T) {
	env := newAPI(t, true)
	owner := env.login("admin", adminPass)
	loja := decode[map[string]string](t, env.do(http.MethodPost, "/api/sites", `{"name":"Loja"}`, withCookie(owner)))["id"]
	if rec := env.do(http.MethodPut, "/api/sites/"+loja, `{"name":"=Loja"}`, withCookie(owner)); rec.Code != http.StatusOK {
		t.Fatalf("ficha: %d", rec.Code)
	}
	newUser := func(name, roles string) string {
		t.Helper()
		rec := env.do(http.MethodPost, "/api/users", `{"username":"`+name+`","password":"senha-inicial-1","roles":`+roles+`}`, withCookie(owner))
		if rec.Code != http.StatusCreated {
			t.Fatalf("criar %s: %d %s", name, rec.Code, rec.Body.String())
		}
		c := env.login(name, "senha-inicial-1")
		if rec := env.do(http.MethodPost, "/api/me/password", `{"current":"senha-inicial-1","new":"senha-nova-123"}`, withCookie(c)); rec.Code != http.StatusOK {
			t.Fatalf("trocar senha de %s: %d", name, rec.Code)
		}
		return name
	}
	newUser("gerente", `{"`+loja+`":"admin","net_default":"technician"}`)
	newUser("tec", `{"net_default":"technician"}`)
	gerente := env.login("gerente", "senha-nova-123")
	tec := env.login("tec", "senha-nova-123")

	all := decode[AuditResponse](t, env.do(http.MethodGet, "/api/audit?facets=1", "", withCookie(owner)))
	has := func(r AuditResponse, action string) bool {
		for _, e := range r.Entries {
			if e.Action == action {
				return true
			}
		}
		return false
	}
	if !has(all, "auth.login") || !has(all, "network.created") || !has(all, "user.created") || all.Facets == nil ||
		len(all.Facets.Users) < 2 {
		t.Fatalf("dono deveria ver tudo: %+v", all)
	}
	if all.Entries[0].ID < all.Entries[len(all.Entries)-1].ID {
		t.Fatal("deveria vir da mais nova para a mais antiga")
	}

	mine := decode[AuditResponse](t, env.do(http.MethodGet, "/api/audit?facets=1", "", withCookie(gerente)))
	if len(mine.Entries) == 0 {
		t.Fatal("admin do local deveria ver as entradas do local")
	}
	for _, e := range mine.Entries {
		if e.NetworkID != loja {
			t.Fatalf("admin da Loja viu entrada de outro local: %+v", e)
		}
	}
	if len(mine.Facets.Networks) != 1 || mine.Facets.Networks[0].ID != loja {
		t.Fatalf("filtros do admin = %+v", mine.Facets)
	}
	if rec := env.do(http.MethodGet, "/api/audit", "", withCookie(tec)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico: %d, quer 403", rec.Code)
	}

	byAction := decode[AuditResponse](t, env.do(http.MethodGet, "/api/audit?action=network.", "", withCookie(owner)))
	for _, e := range byAction.Entries {
		if !strings.HasPrefix(e.Action, "network.") {
			t.Fatalf("filtro por grupo trouxe %s", e.Action)
		}
	}
	if len(byAction.Entries) < 2 {
		t.Fatalf("network.created e network.update: %+v", byAction.Entries)
	}
	future := decode[AuditResponse](t, env.do(http.MethodGet, "/api/audit?from=2999-01-01T00:00:00Z", "", withCookie(owner)))
	if len(future.Entries) != 0 {
		t.Fatalf("filtro de data: %+v", future.Entries)
	}
	if rec := env.do(http.MethodGet, "/api/audit?from=ontem", "", withCookie(owner)); rec.Code != http.StatusBadRequest {
		t.Fatalf("data inválida: %d", rec.Code)
	}

	rec := env.do(http.MethodGet, "/api/audit.csv?network="+loja, "", withCookie(owner))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.HasPrefix(body, "\ufeffid;data_utc;") || !strings.Contains(body, "network.update") ||
		strings.Contains(body, "auth.login") {
		t.Fatalf("CSV: %d %q", rec.Code, body)
	}
	if h := rec.Header(); h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("cabeçalhos do CSV: %v", h)
	}
	if !strings.Contains(body, ";'=Loja;") {
		t.Fatalf("nome com fórmula deveria sair com apóstrofo: %q", body)
	}
	after := decode[AuditResponse](t, env.do(http.MethodGet, "/api/audit?action=audit.export", "", withCookie(owner)))
	if len(after.Entries) != 1 {
		t.Fatalf("exportação deveria ficar registrada: %+v", after.Entries)
	}
}
