package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

func TestRouterInfoAndCheck(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)

	type resp struct{ Routers []inventory.RouterInfo }
	got := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/router", "", withCookie(c)))
	if len(got.Routers) == 0 || got.Routers[0].GatewayIP == "" {
		t.Fatalf("roteadores: %+v", got)
	}
	gw := got.Routers[0].GatewayIP

	data, _ := json.Marshal(proto.RouterResult{CheckID: "r1", GatewayIP: gw, GatewayIsDefault: true, UPnP: proto.UPnPYes,
		MapsDone: true, Maps: []proto.UPnPMapping{{ExternalPort: 8080, Protocol: "TCP", InternalPort: 80, InternalClient: "192.168.1.9", Enabled: true}},
		DNS: &proto.RouterDNS{Source: proto.DNSSourceResolvConf, Servers: []proto.DNSServer{{IP: "1.1.1.1"}}}})
	if _, err := env.inv.Ingest(t.Context(), devseed.AgentID, &proto.Result{ResultID: "res_r1", Kind: proto.KindRouter,
		ObservedAt: time.Now().UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	got = decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/router", "", withCookie(c)))
	ri := got.Routers[0]
	if ri.Result == nil || ri.Result.CheckID != "r1" || len(ri.DNS) != 1 || ri.DNS[0].Name != "Cloudflare" {
		t.Fatalf("info: %+v", ri)
	}

	rec := env.do(http.MethodPost, "/api/networks/net_default/router/check", `{"public_ip":true}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("verificar sem agente: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/check", `{}`, withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("verificar de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/check", `[`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("corpo inválido: %d", rec.Code)
	}

	// Conferência manual e DNS esperado.
	rid := got.Routers[0].RouterID
	if rec := env.do(http.MethodPut, "/api/networks/net_default/router/manual", `{"router_id":"`+rid+`","item":"wps","checked":true}`,
		withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("manual: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/router/manual", `{"router_id":"`+rid+`","item":"x","checked":true}`,
		withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("item inválido: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/expected-dns", `{"router_id":"`+rid+`","ips":["1.2.3.4"]}`,
		withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("dns esperado: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/expected-dns", `{"router_id":"nao_existe","ips":["1.2.3.4"]}`,
		withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("roteador inexistente: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/expected-dns", `{"router_id":"`+rid+`","ips":["abc"]}`,
		withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("IP inválido: %d", rec.Code)
	}
	got = decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/router", "", withCookie(c)))
	if got.Routers[0].Manual["wps"] == "" || len(got.Routers[0].ExpectedDNS) != 1 {
		t.Fatalf("depois: %+v", got.Routers[0])
	}
}
