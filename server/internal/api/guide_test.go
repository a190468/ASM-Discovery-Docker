package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

type guideRunResponse struct {
	Run      inventory.GuideRun `json:"run"`
	Snapshot inventory.Guide    `json:"snapshot"`
}

func TestGuideAPI(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	g := decode[inventory.Guide](t, env.do(http.MethodGet, "/api/networks/net_default/guide", "", withCookie(c)))
	if len(g.Steps) != 6 || len(g.Criteria) != 10 || g.Last != nil {
		t.Fatalf("guia: %d etapas, %d critérios", len(g.Steps), len(g.Criteria))
	}
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	if can := me.Networks[0].Can; can[len(can)-1] != "guide.run" {
		t.Fatalf("admin sem guide.run: %v", can)
	}

	// Pular e retomar.
	if rec := env.do(http.MethodPut, "/api/networks/net_default/guide/skip", `{"step":6,"reason":"x"}`, withCookie(c)); rec.Code != http.StatusConflict {
		t.Fatalf("pular a 6: %d", rec.Code)
	}
	long := `{"step":4,"reason":"` + strings.Repeat("x", 400) + `"}`
	if rec := env.do(http.MethodPut, "/api/networks/net_default/guide/skip", long, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("motivo longo: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/guide/skip", `{"step":4,"reason":"sem acesso"}`, withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/guide/skip", `{"step":4,"reason":"sem  acesso\nagora"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("pular: %d %s", rec.Code, rec.Body.String())
	}
	g = decode[inventory.Guide](t, env.do(http.MethodGet, "/api/networks/net_default/guide", "", withCookie(c)))
	if g.Steps[3].Skip == nil || g.Steps[3].Skip.Reason != "sem acesso agora" || g.Steps[3].Skip.By != "admin" {
		t.Fatalf("pulada: %+v", g.Steps[3].Skip)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/guide/passwords", `{"text":"roteador conferido"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("senhas: %d", rec.Code)
	}

	// Concluir: com pendência, motivo obrigatório.
	if rec := env.do(http.MethodPost, "/api/networks/net_default/guide/conclude", `{}`, withCookie(c)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("sem motivo: %d", rec.Code)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/guide/conclude",
		`{"technician":"André Silva","client":"Padaria","reason":"roteador do provedor"}`, withCookie(c))
	got := decode[guideRunResponse](t, rec)
	if rec.Code != http.StatusOK || got.Run.ID == 0 || got.Run.Technician != "André Silva" || got.Snapshot.Steps[3].Skip == nil {
		t.Fatalf("concluir: %d %+v", rec.Code, got.Run)
	}
	runs := decode[map[string][]inventory.GuideRun](t, env.do(http.MethodGet, "/api/networks/net_default/guide/runs", "", withCookie(c)))
	if len(runs["runs"]) != 1 {
		t.Fatalf("histórico: %+v", runs)
	}
	snap := decode[guideRunResponse](t, env.do(http.MethodGet, "/api/networks/net_default/guide/runs/latest", "", withCookie(c)))
	if snap.Run.ID != got.Run.ID || snap.Snapshot.OKCount != got.Snapshot.OKCount {
		t.Fatalf("foto: %+v", snap.Run)
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/guide/runs/abc", "", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("id inválido: %d", rec.Code)
	}
}
