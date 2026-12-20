package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestAISettingsAndUsage(t *testing.T) {
	vault, err := crypto.OpenVault(crypto.VaultOptions{Key: strings.Repeat("m", 40)})
	if err != nil {
		t.Fatal(err)
	}
	env := newAPI(t, true)
	svc := ai.New(env.db.DB, ai.Options{Vault: vault})
	env.h = NewRouter(Options{UI: fstest.MapFS{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: env.auth,
		Inventory: env.inv, Broker: control.NewBroker(), AI: svc})
	ctx := context.Background()
	owner := env.login("admin", adminPass)

	got := decode[map[string]any](t, env.do(http.MethodGet, "/api/ai/settings", "", withCookie(owner)))
	if got["enabled"] != false || got["key_source"] != "none" || got["can_manage"] != true || got["can_store"] != true ||
		len(got["levels"].([]any)) != 3 || got["vault_source"] != "env" {
		t.Fatalf("settings: %+v", got)
	}
	if rec := env.do(http.MethodPut, "/api/ai/key", `{"key":"sk-ant-api03-chave-secreta-7788"}`, withCookie(owner)); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), "secreta") || !strings.Contains(rec.Body.String(), "sk-ant-…7788") {
		t.Fatalf("guardar: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, "/api/ai/key", `{"key":""}`, withCookie(owner)); rec.Code != http.StatusBadRequest {
		t.Fatalf("chave vazia: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/ai/settings", `{"enabled":true}`, withCookie(owner)); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("ligar: %d %s", rec.Code, rec.Body.String())
	}
	// Auditoria sem a chave em texto aberto.
	var detail string
	if err := env.db.QueryRowContext(ctx, `SELECT detail_json FROM audit_log WHERE action = 'ai.key_set'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, "secreta") || !strings.Contains(detail, "7788") {
		t.Fatalf("auditoria: %s", detail)
	}
	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'ai.settings'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auditoria ai.settings: %d %v", n, err)
	}

	// Um técnico (não owner) vê o estado sem a máscara e não muda nada.
	if _, err := env.auth.CreateAdmin(ctx, "tec", "senha-do-tecnico-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0 WHERE username = 'tec'`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician' WHERE user_id = (SELECT id FROM users WHERE username = 'tec')`); err != nil {
		t.Fatal(err)
	}
	tec := env.login("tec", "senha-do-tecnico-1")
	tg := decode[map[string]any](t, env.do(http.MethodGet, "/api/ai/settings", "", withCookie(tec)))
	if tg["enabled"] != true || tg["key_source"] != "db" || tg["can_manage"] != false || tg["key_masked"] != nil || tg["vault_source"] != nil {
		t.Fatalf("técnico: %+v", tg)
	}
	for _, rq := range []struct{ m, p, b string }{
		{http.MethodPut, "/api/ai/settings", `{"enabled":false}`},
		{http.MethodPut, "/api/ai/key", `{"key":"sk-ant-x-12345678"}`},
		{http.MethodDelete, "/api/ai/key", "{}"},
	} {
		if rec := env.do(rq.m, rq.p, rq.b, withCookie(tec)); rec.Code != http.StatusForbidden {
			t.Fatalf("técnico em %s %s: %d", rq.m, rq.p, rec.Code)
		}
	}

	// Consumo: o técnico só vê a rede dele; o owner vê tudo.
	now := store.FormatTime(time.Now())
	if _, err := env.db.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES ('net_b', 'Padaria', ?)`, now); err != nil {
		t.Fatal(err)
	}
	for _, net := range []string{"net_default", "net_b"} {
		id, err := svc.UsageStart(ctx, ai.KindAnalysis, net, "", "Roteador", "claude-opus-5-5", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.UsageAdd(ctx, id, "claude-opus-5-5", 1000, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if u := decode[ai.Usage](t, env.do(http.MethodGet, "/api/ai/usage", "", withCookie(owner))); u.All.Count != 2 {
		t.Fatalf("owner: %+v", u)
	}
	if u := decode[ai.Usage](t, env.do(http.MethodGet, "/api/ai/usage", "", withCookie(tec))); u.All.Count != 1 || u.Recent[0].NetworkID != "net_default" {
		t.Fatalf("técnico: %+v", u)
	}
	if rec := env.do(http.MethodGet, "/api/ai/usage?network=net_b", "", withCookie(tec)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico em outra rede: %d", rec.Code)
	}
	if u := decode[ai.Usage](t, env.do(http.MethodGet, "/api/ai/usage?network=net_b", "", withCookie(owner))); u.All.Count != 1 {
		t.Fatalf("owner filtrando: %+v", u)
	}

	// Apagar a chave.
	if rec := env.do(http.MethodDelete, "/api/ai/key", "{}", withCookie(owner)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"key_source":"none"`) {
		t.Fatalf("apagar: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/ai/key/test", "{}", withCookie(tec)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "no_key") {
		t.Fatalf("testar sem chave: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAIUnavailable(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	if rec := env.do(http.MethodGet, "/api/ai/settings", "", withCookie(c)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sem serviço: %d", rec.Code)
	}
}
