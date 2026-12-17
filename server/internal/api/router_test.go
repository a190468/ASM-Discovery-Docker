package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/agents"
)

func newTestRouter(ui fstest.MapFS) http.Handler {
	return NewRouter(Options{
		Version: "v0.0.0-test",
		Commit:  "abc123",
		UI:      ui,
		Now:     func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) },
	})
}

func do(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestHealthz(t *testing.T) {
	rec := do(t, newTestRouter(fstest.MapFS{}), http.MethodGet, "/healthz")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, quer 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, quer application/json", ct)
	}
	var got HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	want := HealthResponse{Status: "ok", Version: "v0.0.0-test", Commit: "abc123", Time: "2026-12-17T12:00:00Z"}
	if got != want {
		t.Fatalf("corpo = %+v, quer %+v", got, want)
	}
}

func TestHealthzRejectsPost(t *testing.T) {
	rec := do(t, newTestRouter(fstest.MapFS{}), http.MethodPost, "/healthz")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, quer 405", rec.Code)
	}
}

func TestUnknownAPIRouteIsJSON404(t *testing.T) {
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}}
	rec := do(t, newTestRouter(ui), http.MethodGet, "/api/v1/nada")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, quer 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "spa") {
		t.Fatal("rota /api/ não pode cair no fallback da SPA")
	}
}

func TestSPA(t *testing.T) {
	ui := fstest.MapFS{
		"index.html":    {Data: []byte("<html>spa</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	h := newTestRouter(ui)

	tests := []struct {
		name     string
		method   string
		target   string
		wantCode int
		wantBody string
	}{
		{"raiz serve index", http.MethodGet, "/", 200, "<html>spa</html>"},
		{"arquivo estático", http.MethodGet, "/assets/app.js", 200, "console.log(1)"},
		{"rota do cliente cai no index", http.MethodGet, "/aparelhos/123", 200, "<html>spa</html>"},
		{"POST recusado", http.MethodPost, "/", 405, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, h, tc.method, tc.target)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, quer %d", rec.Code, tc.wantCode)
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("corpo = %q, quer %q", rec.Body.String(), tc.wantBody)
			}
		})
	}
}

func TestSPAWithoutBuild(t *testing.T) {
	rec := do(t, newTestRouter(fstest.MapFS{}), http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, quer 503 quando a SPA não foi compilada", rec.Code)
	}
}

func TestSPAHandlerPathTraversal(t *testing.T) {
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "/../../etc/passwd" // contorna a limpeza do ServeMux
	spaHandler(ui).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "<html>spa</html>" {
		t.Fatalf("status = %d corpo = %q, quer 200 com o index", rec.Code, rec.Body.String())
	}
}

// O ServeMux redireciona caminhos não canônicos. O código mudou entre versões do Go
// (301 até a 1.26, 307 na 1.27), então o teste aceita qualquer redirecionamento.
func TestUncleanPathIsRedirected(t *testing.T) {
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}}
	rec := do(t, newTestRouter(ui), http.MethodGet, "/../../etc/passwd")

	if rec.Code < 300 || rec.Code > 399 {
		t.Fatalf("status = %d, quer um redirecionamento 3xx", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/etc/passwd" {
		t.Fatalf("Location = %q, quer /etc/passwd", loc)
	}
}

type fakeAgents []agents.AgentInfo

func (f fakeAgents) List() []agents.AgentInfo { return f }

func TestAgentsList(t *testing.T) {
	h := NewRouter(Options{UI: fstest.MapFS{}, Agents: fakeAgents{{ID: "agt_1", Connected: true}}})
	rec := do(t, h, http.MethodGet, "/api/agents")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got struct{ Agents []agents.AgentInfo }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Agents) != 1 || got.Agents[0].ID != "agt_1" || !got.Agents[0].Connected {
		t.Fatalf("agents = %+v", got.Agents)
	}

	// Sem hub configurado: lista vazia, não null.
	rec = do(t, NewRouter(Options{UI: fstest.MapFS{}}), http.MethodGet, "/api/agents")
	if strings.TrimSpace(rec.Body.String()) != `{"agents":[]}` {
		t.Fatalf("corpo = %s", rec.Body.String())
	}
}
