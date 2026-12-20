package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

const adminPass = "senha-do-admin-123"

type apiEnv struct {
	t    *testing.T
	h    http.Handler
	db   *store.DB
	auth *authz.Service
	inv  *inventory.Engine
	now  time.Time
}

func newAPI(t *testing.T, withAdmin bool, mutate ...func(*Options)) *apiEnv {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	env := &apiEnv{t: t, db: db, now: time.Now().UTC()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	env.inv = inventory.New(db, inventory.Options{Logger: log})
	if env.auth, err = authz.New(db, nil); err != nil {
		t.Fatal(err)
	}
	if withAdmin {
		if _, err := env.auth.CreateAdmin(ctx, "admin", adminPass); err != nil {
			t.Fatal(err)
		}
		if err := devseed.Seed(ctx, env.inv, env.now); err != nil {
			t.Fatal(err)
		}
	}
	o := Options{UI: fstest.MapFS{}, Logger: log, Auth: env.auth, Inventory: env.inv, Broker: control.NewBroker()}
	for _, m := range mutate {
		m(&o)
	}
	env.h = NewRouter(o)
	return env
}

type reqOpt func(*http.Request)

func withCookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }
func withHeader(k, v string) reqOpt    { return func(r *http.Request) { r.Header.Set(k, v) } }

func (e *apiEnv) do(method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *apiEnv) login(user, pass string) *http.Cookie {
	e.t.Helper()
	rec := e.do(http.MethodPost, "/api/auth/login", `{"username":"`+user+`","password":"`+pass+`"}`)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	e.t.Fatal("login sem cookie de sessão")
	return nil
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("JSON inválido (%d): %v: %s", rec.Code, err, rec.Body.String())
	}
	return v
}

func TestProtectedRoutesNeedSession(t *testing.T) {
	env := newAPI(t, true)
	for _, path := range []string{"/api/me", "/api/agents", "/api/networks/net_default/devices",
		"/api/networks/net_default/summary", "/api/devices/x/history", "/api/ws", "/api/networks/net_default/approvals",
		"/api/networks/net_default/router", "/api/networks/net_default/risks"} {
		rec := env.do(http.MethodGet, path, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s sem sessão: %d, quer 401", path, rec.Code)
		}
	}
	rec := env.do(http.MethodGet, "/api/me", "", withCookie(&http.Cookie{Name: SessionCookie, Value: "forjado"}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie forjado: %d", rec.Code)
	}
}

func TestSetupStatus(t *testing.T) {
	env := newAPI(t, false)
	if got := decode[map[string]bool](t, env.do(http.MethodGet, "/api/auth/setup", "")); !got["needs_admin"] {
		t.Fatal("banco sem usuários deveria pedir o primeiro acesso")
	}
	env = newAPI(t, true)
	if got := decode[map[string]bool](t, env.do(http.MethodGet, "/api/auth/setup", "")); got["needs_admin"] {
		t.Fatal("com admin, needs_admin deveria ser false")
	}
}

func TestLoginCookieAndMe(t *testing.T) {
	env := newAPI(t, true)
	rec := env.do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"errada"}`)
	if rec.Code != http.StatusUnauthorized || decode[map[string]string](t, rec)["error"] != "invalid_credentials" {
		t.Fatalf("senha errada: %d %s", rec.Code, rec.Body.String())
	}

	c := env.login("admin", adminPass)
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie = %+v, quer HttpOnly, SameSite=Strict, Path=/", c)
	}
	if c.Secure {
		t.Fatal("em HTTP sem proxy o cookie não pode ser Secure (o navegador não o devolveria)")
	}
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	if me.User.Username != "admin" || len(me.Networks) != 1 || me.Networks[0].ID != "net_default" || me.Networks[0].Role != authz.RoleAdmin {
		t.Fatalf("me = %+v", me)
	}

	// Atrás de proxy TLS o cookie sai Secure.
	rec = env.do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"`+adminPass+`"}`, withHeader("X-Forwarded-Proto", "https"))
	if cs := rec.Result().Cookies(); len(cs) == 0 || !cs[0].Secure {
		t.Fatalf("cookie atrás de HTTPS deveria ser Secure: %+v", cs)
	}

	rec = env.do(http.MethodPost, "/api/auth/logout", "{}", withCookie(c))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/me", "", withCookie(c)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("depois do logout: %d", rec.Code)
	}
}

func TestLoginRejectsCrossSite(t *testing.T) {
	env := newAPI(t, true)
	body := `{"username":"admin","password":"` + adminPass + `"}`
	if rec := env.do(http.MethodPost, "/api/auth/login", body, withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("Origin de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/auth/login", body, withHeader("Sec-Fetch-Site", "cross-site")); rec.Code != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site cross-site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/auth/login", body, withHeader("Content-Type", "application/x-www-form-urlencoded")); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("formulário: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/auth/login", body, withHeader("Origin", "http://example.com")); rec.Code != http.StatusOK {
		t.Fatalf("mesma origem (Host example.com): %d", rec.Code)
	}
}

func TestLoginLockout(t *testing.T) {
	env := newAPI(t, true)
	for i := 0; i < authz.MaxFailures; i++ {
		env.do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"errada"}`)
	}
	rec := env.do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"`+adminPass+`"}`)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("bloqueio: %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestDevicesSummaryAndHistory(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)

	rec := env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(c))
	got := decode[struct{ Devices []inventory.Device }](t, rec)
	if len(got.Devices) != 8 {
		t.Fatalf("aparelhos = %d, quer 8", len(got.Devices))
	}
	byIP := map[string]inventory.Device{}
	for _, d := range got.Devices {
		byIP[d.IP] = d
	}
	gw := byIP[devseed.GatewayIP]
	if !gw.IsGateway || gw.Type != "Roteador" {
		t.Fatalf("gateway = %+v", gw)
	}
	var tcp80, udp53 bool
	for _, p := range gw.Ports {
		tcp80 = tcp80 || (p.Proto == "tcp" && p.Port == 80)
		udp53 = udp53 || (p.Proto == "udp" && p.Port == 53)
	}
	if !tcp80 || !udp53 || gw.PortsCheckedAt == "" {
		t.Fatalf("portas do gateway = %+v (checked %q)", gw.Ports, gw.PortsCheckedAt)
	}
	if !byIP[devseed.AgentIP].IsAgent {
		t.Fatal("host do agente sem is_agent")
	}
	if st := byIP[devseed.AbsentIP].State; st != inventory.StateAbsent {
		t.Fatalf("aparelho sumido há 2 rodadas: state = %s", st)
	}
	// Ordem do original: online por IP, ausentes no fim.
	if got.Devices[0].IP != devseed.GatewayIP || got.Devices[len(got.Devices)-1].IP != devseed.AbsentIP {
		t.Fatalf("ordem: primeiro %s, último %s", got.Devices[0].IP, got.Devices[len(got.Devices)-1].IP)
	}

	sum := decode[inventory.Summary](t, env.do(http.MethodGet, "/api/networks/net_default/summary", "", withCookie(c)))
	if len(sum.Scans) != 3 {
		t.Fatalf("rodadas no resumo = %d", len(sum.Scans))
	}
	last := sum.Scans[2]
	if last.Online != 7 || last.Total != 8 || last.OpenPorts == nil || *last.OpenPorts == 0 || last.AvgRTTms == nil || last.Types == nil {
		t.Fatalf("última rodada = %+v", last)
	}
	if len(sum.Types) == 0 {
		t.Fatal("resumo sem tipos")
	}

	hist := decode[struct{ Lines []HistoryLine }](t, env.do(http.MethodGet, "/api/devices/"+byIP[devseed.AbsentIP].ID+"/history?period=7d", "", withCookie(c)))
	if len(hist.Lines) < 2 || hist.Lines[0].Kind != inventory.EventAbsent {
		t.Fatalf("histórico do ausente (mais recente primeiro) = %+v", hist.Lines)
	}
	if rec := env.do(http.MethodGet, "/api/devices/"+gw.ID+"/history?period=1y", "", withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("período inválido: %d", rec.Code)
	}
}

// RBAC por rede: sem papel na rede = 404 (não revela que existe); viewer vê
// mas não varre; aparelho de outra rede também some.
func TestRBACPerNetwork(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	now := store.FormatTime(time.Now())
	if _, err := env.db.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES ('net_b', 'Padaria', ?)`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.CreateAdmin(ctx, "outro", "senha-do-outro-123"); err != nil {
		t.Fatal(err)
	}
	// "outro" vira só viewer em net_b (sem papel em net_default).
	if _, err := env.db.ExecContext(ctx, `DELETE FROM role_bindings WHERE user_id = (SELECT id FROM users WHERE username = 'outro')`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
		SELECT id, 'net_b', 'viewer', ? FROM users WHERE username = 'outro'`, now); err != nil {
		t.Fatal(err)
	}
	c := env.login("outro", "senha-do-outro-123")

	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	if len(me.Networks) != 1 || me.Networks[0].ID != "net_b" || len(me.Networks[0].Can) != 1 {
		t.Fatalf("me = %+v", me)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("rede sem papel: %d, quer 404", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_b/devices", "", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("viewer na própria rede: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_b/scan", "{}", withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer varrendo: %d, quer 403", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_b", `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer renomeando: %d, quer 403", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_b/guide", "", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("viewer vendo o Guia: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_b/guide/conclude", `{"reason":"x"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer concluindo o Guia: %d, quer 403", rec.Code)
	}
	var devID string
	if err := env.db.QueryRowContext(ctx, `SELECT id FROM devices LIMIT 1`).Scan(&devID); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(http.MethodGet, "/api/devices/"+devID+"/history", "", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("histórico de aparelho de outra rede: %d, quer 404", rec.Code)
	}
	// /api/agents só mostra agentes das redes do usuário.
	env2 := newAPI(t, true, func(o *Options) {
		o.Agents = fakeAgents{{ID: devseed.AgentID, Connected: true}, {ID: "agt_desconhecido", Connected: true}}
	})
	admin := env2.login("admin", adminPass)
	list := decode[struct{ Agents []agents.AgentInfo }](t, env2.do(http.MethodGet, "/api/agents", "", withCookie(admin)))
	if len(list.Agents) != 1 || list.Agents[0].ID != devseed.AgentID {
		t.Fatalf("agents = %+v", list.Agents)
	}
}

func TestScanWithoutAgentAndAudit(t *testing.T) {
	env := newAPI(t, true, func(o *Options) {})
	c := env.login("admin", adminPass)
	rec := env.do(http.MethodPost, "/api/networks/net_default/scan", "{}", withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("varrer sem agente: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/scan", "{}", withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("varrer de outro site: %d", rec.Code)
	}
}

func TestProbeWithoutAgent(t *testing.T) {
	env := newAPI(t, true, func(o *Options) {})
	c := env.login("admin", adminPass)
	rec := env.do(http.MethodPost, "/api/networks/net_default/probe", `{"device_id":""}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("sondar sem agente: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/probe", `{`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("json ruim: %d", rec.Code)
	}
	rec = env.do(http.MethodPost, "/api/networks/net_default/probe", `{"mode":"total"}`, withCookie(c))
	if rec.Code != http.StatusBadRequest || decode[map[string]string](t, rec)["error"] != "bad_mode" {
		t.Fatalf("modo desconhecido: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/probe", "{}", withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("sondar de outro site: %d", rec.Code)
	}
}
