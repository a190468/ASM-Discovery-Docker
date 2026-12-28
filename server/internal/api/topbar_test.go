package api

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

func TestEventsUnreadAndMarkRead(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	type resp struct {
		Groups    []EventGroup
		Unread    int
		ReadUntil string `json:"read_until"`
		Newest    string
	}
	// 1ª vez: o que já existe conta como lido.
	first := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/events?period=7d", "", withCookie(c)))
	if len(first.Groups) == 0 || first.Unread != 0 || first.Newest == "" {
		t.Fatalf("1ª leitura: %d grupos, %d não lidos, newest %q", len(first.Groups), first.Unread, first.Newest)
	}
	// Com a marca antes da 1ª varredura, tudo vira não lido.
	var uid string
	if err := env.db.QueryRowContext(context.Background(), `SELECT id FROM users WHERE username = 'admin'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	old := env.now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano)
	if err := env.auth.SetPref(context.Background(), uid, readUntilKey("net_default"), old); err != nil {
		t.Fatal(err)
	}
	got := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/events?period=7d", "", withCookie(c)))
	if got.Unread == 0 {
		t.Fatal("sem não lidos depois de recuar a marca")
	}
	sum := 0
	for _, g := range got.Groups {
		sum += g.Unread
		for i := 1; i < len(g.Lines); i++ {
			if g.Lines[i].At > g.Lines[i-1].At {
				t.Fatalf("%s: linhas fora de ordem", g.Name)
			}
		}
	}
	if sum != got.Unread {
		t.Fatalf("soma dos grupos %d != total %d", sum, got.Unread)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/events/read", `{"until":"`+got.Newest+`"}`, withCookie(c))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("marcar lido: %d %s", rec.Code, rec.Body.String())
	}
	if after := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/events?period=7d", "", withCookie(c))); after.Unread != 0 {
		t.Fatalf("depois de marcar: %d não lidos", after.Unread)
	}
	// A marca não volta para trás.
	_ = env.do(http.MethodPost, "/api/networks/net_default/events/read", `{"until":"2000-01-01T00:00:00Z"}`, withCookie(c))
	if after := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/events?period=7d", "", withCookie(c))); after.Unread != 0 {
		t.Fatalf("marca recuou: %d não lidos", after.Unread)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/events?period=1y", "", withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("período inválido: %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/networks/outra/events", "", withCookie(c)); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("rede alheia: %d", rec.Code)
	}
}

func TestPrefsWhitelist(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	if rec := env.do(http.MethodPut, "/api/me/prefs", `{"key":"ui.zoom","value":"110"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("gravar ui.zoom: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, "/api/me/prefs", `{"key":"ui.events_help","value":"1"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("gravar ui.events_help: %d %s", rec.Code, rec.Body.String())
	}
	_ = env.do(http.MethodPut, "/api/me/prefs", `{"key":"ui.events_help","value":""}`, withCookie(c))
	for _, body := range []string{
		`{"key":"events.read_until.net_default","value":"2099-01-01T00:00:00Z"}`,
		`{"key":"qualquer","value":"x"}`,
		`{"key":"ui.font","value":"` + string(make([]byte, 65)) + `"}`,
	} {
		if rec := env.do(http.MethodPut, "/api/me/prefs", body, withCookie(c)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	got := decode[struct{ Prefs map[string]string }](t, env.do(http.MethodGet, "/api/me/prefs", "", withCookie(c)))
	if got.Prefs["ui.zoom"] != "110" || len(got.Prefs) != 1 {
		t.Fatalf("prefs = %v", got.Prefs)
	}
	_ = env.do(http.MethodPut, "/api/me/prefs", `{"key":"ui.zoom","value":""}`, withCookie(c))
	if got := decode[struct{ Prefs map[string]string }](t, env.do(http.MethodGet, "/api/me/prefs", "", withCookie(c))); len(got.Prefs) != 0 {
		t.Fatalf("valor vazio não apagou: %v", got.Prefs)
	}
}

func TestAbout(t *testing.T) {
	env := newAPI(t, true, func(o *Options) { o.Version, o.Commit, o.SupportEmail = "v9", "abc", "suporte@example.org" })
	c := env.login("admin", adminPass)
	got := decode[AboutResponse](t, env.do(http.MethodGet, "/api/about", "", withCookie(c)))
	if got.Version != "v9" || got.Commit != "abc" || got.SchemaVersion < 6 || got.SupportEmail != "suporte@example.org" {
		t.Fatalf("about = %+v", got)
	}
	if rec := env.do(http.MethodGet, "/api/about", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
}

// Interruptor "Repetir a cada 10 min": por rede, padrão ligado, auditado.
func TestAutoScanToggle(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	type resp struct{ Enabled bool }
	if got := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/auto-scan", "", withCookie(c))); !got.Enabled {
		t.Fatal("padrão deveria ser ligado")
	}
	rec := env.do(http.MethodPut, "/api/networks/net_default/auto-scan", `{"enabled":false}`, withCookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("desligar: %d %s", rec.Code, rec.Body.String())
	}
	if got := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/auto-scan", "", withCookie(c))); got.Enabled {
		t.Fatal("continua ligado depois de desligar")
	}
	var n int
	if err := env.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM audit_log WHERE action = 'network.auto_scan' AND network_id = 'net_default'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auditoria: %d %v", n, err)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/auto-scan", `{}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("sem enabled: %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/auto-scan", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
}

// Renomear a rede: só admin, nome válido, auditado e visível em /api/me.
func TestRenameNetwork(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	if len(me.Networks) == 0 || !slices.Contains(me.Networks[0].Can, authz.ActionManageNetwork) {
		t.Fatalf("admin sem network.manage: %+v", me.Networks)
	}
	rec := env.do(http.MethodPut, "/api/networks/net_default", `{"name":"  Casa Curitiba  "}`, withCookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("renomear: %d %s", rec.Code, rec.Body.String())
	}
	me = decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	if me.Networks[0].Name != "Casa Curitiba" {
		t.Fatalf("nome = %q", me.Networks[0].Name)
	}
	var n int
	if err := env.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM audit_log WHERE action = 'network.rename' AND network_id = 'net_default'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auditoria: %d %v", n, err)
	}
	for _, body := range []string{`{"name":"   "}`, `{"name":"` + strings.Repeat("x", 65) + `"}`, `{`} {
		if rec := env.do(http.MethodPut, "/api/networks/net_default", body, withCookie(c)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default", `{"name":"x"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
}

// A última rede escolhida volta em /api/me e no login, por usuário, e só
// enquanto ele tem acesso a ela.
func TestMeLastNetwork(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	if _, err := env.db.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES ('net_b', 'A Padaria', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.CreateAdmin(ctx, "outro", "senha-do-outro-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `INSERT OR IGNORE INTO role_bindings (user_id, network_id, role, granted_at)
		SELECT id, 'net_b', 'admin', '2026-01-01T00:00:00Z' FROM users`); err != nil {
		t.Fatal(err)
	}
	last := func(c *http.Cookie) string {
		t.Helper()
		return decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c))).LastNetwork
	}
	c := env.login("admin", adminPass)
	if got := last(c); got != "" {
		t.Fatalf("sem escolha: %q", got)
	}
	if rec := env.do(http.MethodPut, "/api/me/prefs", `{"key":"ui.network","value":"net_default"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("gravar ui.network: %d %s", rec.Code, rec.Body.String())
	}
	if got := last(c); got != "net_default" {
		t.Fatalf("mesma sessão: %q", got)
	}
	if got := last(env.login("admin", adminPass)); got != "net_default" {
		t.Fatalf("sessão nova: %q", got)
	}
	if got := last(env.login("outro", "senha-do-outro-123")); got != "" {
		t.Fatalf("a escolha vazou para outro usuário: %q", got)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE networks SET archived = 1 WHERE id = 'net_default'`); err != nil {
		t.Fatal(err)
	}
	if got := last(c); got != "" {
		t.Fatalf("rede arquivada: %q", got)
	}
}

// Toda preferência que a interface grava (web/src/App.tsx) é aceita e volta.
func TestPrefsUsedByUI(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	want := map[string]string{"ui.font": "inter", "ui.zoom": "g", "ui.events_help": "1", "ui.router_help": "1", "ui.indicators_help": "1",
		"ui.guest_help": "1", "ui.network": "net_default", "ui.csv_format": "standard", "ui.guide_step": "4", "ui.guide_help": "1"}
	for k, v := range want {
		if rec := env.do(http.MethodPut, "/api/me/prefs", `{"key":"`+k+`","value":"`+v+`"}`, withCookie(c)); rec.Code != http.StatusNoContent {
			t.Errorf("gravar %s: %d %s", k, rec.Code, rec.Body.String())
		}
	}
	got := decode[struct{ Prefs map[string]string }](t, env.do(http.MethodGet, "/api/me/prefs", "", withCookie(c)))
	if !maps.Equal(got.Prefs, want) {
		t.Fatalf("prefs = %v, quer %v", got.Prefs, want)
	}
}
