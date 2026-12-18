package api

import (
	"net/http"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

func TestIndicators(t *testing.T) {
	env := newAPI(t, true)
	if rec := env.do(http.MethodGet, "/api/networks/net_default/indicators", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", rec.Code)
	}
	c := env.login("admin", adminPass)
	rec := env.do(http.MethodGet, "/api/networks/net_default/indicators", "", withCookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("indicadores: %d %s", rec.Code, rec.Body.String())
	}
	got := decode[inventory.Indicators](t, rec)
	if got.Max != inventory.KPIMaxVisits || got.NetworkID != "net_default" || len(got.Visits) == 0 {
		t.Fatalf("indicadores: %+v", got)
	}
	last := got.Visits[len(got.Visits)-1]
	if last.High == 0 || last.Points == 0 {
		t.Fatalf("última visita sem os achados do devseed: %+v", last)
	}
}
