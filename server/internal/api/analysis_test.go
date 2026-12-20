package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

const apiNVDBody = `{"totalResults": 1, "vulnerabilities": [
 {"cve": {"id": "CVE-2023-1111", "vulnStatus": "Analyzed", "published": "2023-03-01T10:00:00.000",
   "descriptions": [{"lang": "en", "value": "Buffer overflow in the web panel."}],
   "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]}`

func newAnalysisAPI(t *testing.T) (*apiEnv, *ai.Service) {
	t.Helper()
	ctx := context.Background()
	vault, err := crypto.OpenVault(crypto.VaultOptions{Key: strings.Repeat("m", 40)})
	if err != nil {
		t.Fatal(err)
	}
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(apiNVDBody))
	}))
	t.Cleanup(nvd.Close)
	claude := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answer := `{"summary":"Resumo.","findings":[{"cve_id":"CVE-2023-1111","applies":"sim","reason":"r","plain_explanation":"p","recommendation":"a"}],` +
			`"general_recommendations":[],"not_verified":[]}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
			"stop_reason": "end_turn", "content": []map[string]any{{"type": "text", "text": answer}},
			"usage": map[string]any{"input_tokens": 1000, "output_tokens": 500}})
	}))
	t.Cleanup(claude.Close)

	env := newAPI(t, true)
	svc := ai.New(env.db.DB, ai.Options{Vault: vault, BaseURL: claude.URL})
	n := ai.NewNVD(env.db.DB, nvd.URL, nil, nil)
	n.SetGap(time.Millisecond)
	bg, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	an := ai.NewAnalyzer(bg, svc, n, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	env.h = NewRouter(Options{UI: fstest.MapFS{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: env.auth,
		Inventory: env.inv, Broker: control.NewBroker(), AI: svc, Analyzer: an})
	return env, svc
}

func addUser(t *testing.T, env *apiEnv, name, role string) *http.Cookie {
	t.Helper()
	ctx := context.Background()
	pass := "senha-de-" + name + "-1"
	if _, err := env.auth.CreateAdmin(ctx, name, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0 WHERE username = ?`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)`, role, name); err != nil {
		t.Fatal(err)
	}
	return env.login(name, pass)
}

func pollAnalysis(t *testing.T, env *apiEnv, c *http.Cookie, sid, state string) ai.SessionView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		v := decode[ai.SessionView](t, env.do(http.MethodGet, "/api/ai/analyses/"+sid, "", withCookie(c)))
		if v.State == state {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("análise não chegou a %q", state)
	return ai.SessionView{}
}

func TestAnalysisAPI(t *testing.T) {
	env, svc := newAnalysisAPI(t)
	ctx := context.Background()
	owner := env.login("admin", adminPass)
	tec := addUser(t, env, "tec", "technician")
	viewer := addUser(t, env, "olho", "viewer")
	devs := decode[struct {
		Devices []inventory.Device `json:"devices"`
	}](t, env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(owner)))
	var dev string
	for _, d := range devs.Devices {
		if d.Model != "" {
			dev = d.ID // MacBook-Pro: tem modelo, então há busca no NVD
		}
	}
	start := "/api/devices/" + dev + "/analysis"

	// IA desligada: 409 e nada sai.
	if rec := env.do(http.MethodPost, start, `{"lang":"pt"}`, withCookie(tec)); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ai_off") {
		t.Fatalf("desligada: %d %s", rec.Code, rec.Body.String())
	}
	if err := svc.SetKey(ctx, "sk-ant-api03-teste-0001"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(http.MethodPost, start, `{"lang":"pt"}`, withCookie(viewer)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer abrindo: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, start, `{"lang":"pt"}`, withCookie(tec), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	rec := env.do(http.MethodPost, start, `{"lang":"pt"}`, withCookie(tec))
	v := decode[ai.SessionView](t, rec)
	if rec.Code != http.StatusOK || v.ID == "" {
		t.Fatalf("abrir: %d %s", rec.Code, rec.Body.String())
	}
	v = pollAnalysis(t, env, tec, v.ID, ai.StateReady)
	if v.Candidates != 1 || v.Texts["padrao"] == "" {
		t.Fatalf("pronto: %+v", v)
	}
	// A sessão é de quem abriu.
	if rec := env.do(http.MethodGet, "/api/ai/analyses/"+v.ID, "", withCookie(viewer)); rec.Code != http.StatusNotFound {
		t.Fatalf("outro usuário: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/ai/analyses/"+v.ID+"/send", `{"level":"padrao","text":" "}`, withCookie(tec)); rec.Code != http.StatusBadRequest {
		t.Fatalf("texto vazio: %d", rec.Code)
	}
	body, _ := json.Marshal(map[string]string{"level": "padrao", "text": v.Texts["padrao"]})
	if rec := env.do(http.MethodPost, "/api/ai/analyses/"+v.ID+"/send", string(body), withCookie(tec)); rec.Code != http.StatusAccepted {
		t.Fatalf("enviar: %d %s", rec.Code, rec.Body.String())
	}
	v = pollAnalysis(t, env, tec, v.ID, ai.StateDone)
	if v.Result == nil || v.Result.Yes != 1 || !v.Result.Saved {
		t.Fatalf("resultado: %+v", v.Result)
	}

	// Gravada: o viewer vê a lista e o registro (com o texto que saiu).
	list := decode[[]ai.Analysis](t, env.do(http.MethodGet, "/api/devices/"+dev+"/analyses", "", withCookie(viewer)))
	if len(list) != 1 || list[0].SentText != nil {
		t.Fatalf("lista: %+v", list)
	}
	x := decode[ai.Analysis](t, env.do(http.MethodGet, "/api/analyses/"+strconv.FormatInt(list[0].ID, 10), "", withCookie(viewer)))
	if x.SentText == nil || *x.SentText != v.Texts["padrao"] {
		t.Fatalf("registro: %+v", x)
	}
	if rec := env.do(http.MethodGet, "/api/analyses/999", "", withCookie(viewer)); rec.Code != http.StatusNotFound {
		t.Fatalf("inexistente: %d", rec.Code)
	}
	// Linha do tempo do aparelho ganha a análise.
	if rec := env.do(http.MethodGet, "/api/devices/"+dev+"/history", "", withCookie(viewer)); !strings.Contains(rec.Body.String(), "Análise de vulnerabilidade: 1 se aplica") {
		t.Fatalf("histórico: %s", rec.Body.String())
	}
	// Cancelar não falha mesmo depois de concluída.
	if rec := env.do(http.MethodDelete, "/api/ai/analyses/"+v.ID, "{}", withCookie(tec)); rec.Code != http.StatusNoContent {
		t.Fatalf("cancelar: %d", rec.Code)
	}
}
