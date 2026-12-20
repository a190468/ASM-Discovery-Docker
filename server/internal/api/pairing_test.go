package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

const testPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// Adicionar agente: o token sai uma vez, já no .env; fica na lista até ser
// usado ou cancelado; o pareamento leva o agente para a rede do token.
func TestPairingTokens(t *testing.T) {
	var forgotten []string
	env := newAPI(t, true, func(o *Options) {
		o.Pairing = &PairingConfig{ServerURL: "wss://asm.exemplo:8443", ServerPin: testPin,
			Forget: func(id string) { forgotten = append(forgotten, id) }}
	})
	ctx := context.Background()
	if _, err := env.db.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES ('net_b', 'Padaria', ?)`,
		store.FormatTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
		SELECT id, 'net_b', 'admin', ? FROM users WHERE username = 'admin'`, store.FormatTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	c := env.login("admin", adminPass)

	rec := env.do(http.MethodPost, "/api/networks/net_b/agent-tokens", `{"label":"Pi da recepção"}`, withCookie(c))
	if rec.Code != http.StatusCreated {
		t.Fatalf("emitir token: %d %s", rec.Code, rec.Body.String())
	}
	got := decode[IssuedToken](t, rec)
	if got.Token == "" || got.NetworkID != "net_b" || got.Label != "Pi da recepção" {
		t.Fatalf("token = %+v", got)
	}
	for _, want := range []string{"ASM_SERVER_URL=wss://asm.exemplo:8443\n", "ASM_SERVER_PIN=" + testPin + "\n",
		"ASM_PAIRING_TOKEN=" + got.Token + "\n", `local "Padaria"`} {
		if !strings.Contains(got.EnvFile, want) {
			t.Errorf(".env sem %q:\n%s", want, got.EnvFile)
		}
	}
	exp, _ := time.Parse(time.RFC3339, got.ExpiresAt)
	if d := time.Until(exp); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("prazo padrão deveria ser 24 h, vence em %v", d)
	}

	info := decode[PairingInfo](t, env.do(http.MethodGet, "/api/networks/net_b/agent-tokens", "", withCookie(c)))
	if len(info.Tokens) != 1 || info.Tokens[0].ID != got.ID || info.ServerPin != testPin {
		t.Fatalf("lista = %+v", info)
	}
	if strings.Contains(env.do(http.MethodGet, "/api/networks/net_b/agent-tokens", "", withCookie(c)).Body.String(), got.Token) {
		t.Fatal("a lista não pode devolver o token")
	}

	// O pareamento consome o token e põe o agente na rede dele.
	net, ok, err := env.inv.RedeemPairingToken(ctx, got.Token, "agt_aaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil || !ok || net != "net_b" {
		t.Fatalf("redeem = %q %v %v", net, ok, err)
	}
	if _, ok, _ := env.inv.RedeemPairingToken(ctx, got.Token, "agt_bbbbbbbbbbbbbbbbbbbbbbbb"); ok {
		t.Fatal("token reutilizado")
	}
	if err := env.inv.AgentEnrolledIn(ctx, "agt_aaaaaaaaaaaaaaaaaaaaaaaa", net, "pi", "1.0", ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.inv.AgentNetwork(ctx, "agt_aaaaaaaaaaaaaaaaaaaaaaaa"); n != "net_b" {
		t.Fatalf("agente pareado na rede %q", n)
	}
	info = decode[PairingInfo](t, env.do(http.MethodGet, "/api/networks/net_b/agent-tokens", "", withCookie(c)))
	if len(info.Tokens) != 0 {
		t.Fatalf("token usado continua na lista: %+v", info.Tokens)
	}

	// Cancelar: some da lista e não pareia mais.
	tok2 := decode[IssuedToken](t, env.do(http.MethodPost, "/api/networks/net_b/agent-tokens", `{"ttl_hours":1}`, withCookie(c)))
	if rec := env.do(http.MethodDelete, "/api/networks/net_default/agent-tokens/"+tok2.ID, "{}", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("cancelar token de outra rede: %d, quer 404", rec.Code)
	}
	if rec := env.do(http.MethodDelete, "/api/networks/net_b/agent-tokens/"+tok2.ID, "{}", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("cancelar: %d", rec.Code)
	}
	if _, ok, _ := env.inv.RedeemPairingToken(ctx, tok2.Token, "agt_cccccccccccccccccccccccc"); ok {
		t.Fatal("token cancelado pareou")
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_b/agent-tokens", `{"ttl_hours":200}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("prazo acima de 7 dias: %d, quer 400", rec.Code)
	}

	// Remover agente: sai da lista da rede, o hub derruba a sessão e o
	// certificado deixa de valer.
	if rec := env.do(http.MethodPost, "/api/networks/net_b/agents/"+devseed.AgentID+"/revoke", "{}", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("remover agente de outra rede: %d, quer 404", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/agents/"+devseed.AgentID+"/revoke", "{}", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("remover agente: %d %s", rec.Code, rec.Body.String())
	}
	if revoked, _ := env.inv.AgentRevoked(ctx, devseed.AgentID); !revoked || len(forgotten) != 1 {
		t.Fatalf("revogado=%v forgotten=%v", revoked, forgotten)
	}
	if list, _ := env.inv.NetworkAgents(ctx, "net_default"); len(list) != 0 {
		t.Fatalf("agente removido continua na rede: %+v", list)
	}
	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action IN
		('agent.token_issued', 'agent.token_cancelled', 'agent.revoked')`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("auditoria = %d %v, quer 4", n, err)
	}
}

// Só admin da rede emite token; sem endereço público, a tela recebe 409.
func TestPairingTokensGuards(t *testing.T) {
	env := newAPI(t, true, func(o *Options) { o.Pairing = &PairingConfig{ServerPin: testPin} })
	c := env.login("admin", adminPass)
	if rec := env.do(http.MethodPost, "/api/networks/net_default/agent-tokens", `{}`, withCookie(c)); rec.Code != http.StatusConflict {
		t.Fatalf("sem ServerURL: %d, quer 409", rec.Code)
	}
	ctx := context.Background()
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician'`); err != nil {
		t.Fatal(err)
	}
	c = env.login("admin", adminPass)
	if rec := env.do(http.MethodGet, "/api/networks/net_default/agent-tokens", "", withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico vendo tokens: %d, quer 403", rec.Code)
	}

	off := newAPI(t, true)
	c = off.login("admin", adminPass)
	if rec := off.do(http.MethodGet, "/api/networks/net_default/agent-tokens", "", withCookie(c)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sem listener de agentes: %d, quer 503", rec.Code)
	}
}
