package api

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

type scanAuthResp struct {
	Networks []ScanAuthView `json:"networks"`
}

func TestScanAuthAPI(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	const url = "/api/networks/net_default/scan-auth"
	n := proto.LocalNetwork{Key: "k1", Interface: "eth0", Subnet: "10.0.0.0/24", GatewayIP: "10.0.0.1"}
	if _, err := env.inv.NetworksSeen(ctx, devseed.AgentID, []proto.LocalNetwork{n}); err != nil {
		t.Fatal(err)
	}
	c := env.login("admin", adminPass)
	if me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c))); !slices.Contains(me.Networks[0].Can, "scan.authorize") {
		t.Fatalf("a tela não saberia que pode responder: %v", me.Networks[0].Can)
	}
	if l := decode[scanAuthResp](t, env.do(http.MethodGet, url, "", withCookie(c))); len(l.Networks) != 1 || l.Networks[0].Status != "pending" || l.Networks[0].Here {
		t.Fatalf("lista = %+v", l)
	}
	for body, want := range map[string]string{
		`{"keys":["k1"]}`: "bad_request",
		`{"allow":false}`: "bad_request",
		`{"keys":["k1"],"allow":true,"basis":"own","authorized_by":"Ana","ai_allowed":true}`:                    "not_declared",
		`{"keys":["k1"],"allow":true,"declared":true,"basis":"own","authorized_by":" ","ai_allowed":true}`:      "incomplete",
		`{"keys":["k1"],"allow":true,"declared":true,"basis":"talvez","authorized_by":"Ana","ai_allowed":true}`: "incomplete",
		`{"keys":["k1"],"allow":true,"declared":true,"basis":"own","authorized_by":"Ana"}`:                      "incomplete",
	} {
		rec := env.do(http.MethodPut, url, body, withCookie(c))
		if rec.Code != http.StatusBadRequest || decode[map[string]string](t, rec)["error"] != want {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	ok := `{"keys":["k1"],"allow":true,"declared":true,"basis":"written","authorized_by":"Ana, gerente","reference":"e-mail 3/1","ai_allowed":false,"place":{"network_id":"net_default"}}`
	l := decode[scanAuthResp](t, env.do(http.MethodPut, url, ok, withCookie(c)))
	if s := l.Networks[0]; s.Status != "authorized" || s.DecidedBy != "admin" || s.Reference != "e-mail 3/1" {
		t.Fatalf("gravada = %+v", s)
	}
	if rec := env.do(http.MethodPut, url, `{"keys":["outra"],"allow":false}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("rede desconhecida: %d", rec.Code)
	}

	// Somente leitura vê o registro, mas não responde; o técnico responde.
	for _, u := range []struct {
		name, role string
		want       int
	}{{"leitor", "viewer", http.StatusForbidden}, {"tecnico", "technician", http.StatusOK}} {
		uc := addUser(t, env, u.name, u.role)
		if rec := env.do(http.MethodGet, url, "", withCookie(uc)); rec.Code != http.StatusOK {
			t.Fatalf("%s lendo: %d", u.name, rec.Code)
		}
		if rec := env.do(http.MethodPut, url, ok, withCookie(uc)); rec.Code != u.want {
			t.Fatalf("%s respondendo: %d %s", u.name, rec.Code, rec.Body.String())
		}
	}
}

type fixedAgents []agents.AgentInfo

func (f fixedAgents) List() []agents.AgentInfo { return f }

// "Que rede é esta?": o técnico separa a rede nova e continua a vê-la; trocar
// roteador ou mexer em rede alheia é do admin. Com a rede visitada na tela, a
// próxima pergunta também aparece, e a rede de origem avisa que está parada.
func TestScanPlaceAPI(t *testing.T) {
	ctx := context.Background()
	at := func(key string) proto.LocalNetwork {
		return proto.LocalNetwork{Key: key, Interface: "eth0", Subnet: "10.0.0.0/24", GatewayIP: "10.0.0.1", GatewayMAC: key}
	}
	hub := fixedAgents{{ID: devseed.AgentID, Connected: true, ScanAuth: true, Networks: []proto.LocalNetwork{at("k1")}}}
	env := newAPI(t, true, func(o *Options) { o.Agents = hub })
	see := func(key string) {
		t.Helper()
		hub[0].Networks[0] = at(key)
		if _, err := env.inv.NetworksSeen(ctx, devseed.AgentID, hub[0].Networks); err != nil {
			t.Fatal(err)
		}
	}
	see("k1")
	const home = "/api/networks/net_default/scan-auth"
	tec, dono := addUser(t, env, "tecnico", "technician"), env.login("admin", adminPass)
	l := decode[ScanAuthResponse](t, env.do(http.MethodGet, home, "", withCookie(tec)))
	if !l.Elsewhere || len(l.Networks) != 1 || !l.Networks[0].Here || !l.Networks[0].AskPlace {
		t.Fatalf("antes = %+v", l)
	}
	put := func(c *http.Cookie, key, place string, want int, code string) ScanAuthResponse {
		t.Helper()
		body := `{"keys":["` + key + `"],"allow":true,"declared":true,"basis":"own","authorized_by":"Ana","ai_allowed":true` + place + `}`
		rec := env.do(http.MethodPut, home, body, withCookie(c))
		if rec.Code != want || code != "" && decode[map[string]string](t, rec)["error"] != code {
			t.Fatalf("%s: %d %s", place, rec.Code, rec.Body.String())
		}
		return decode[ScanAuthResponse](t, rec)
	}
	other, err := env.inv.CreateSite(ctx, "Outra")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := env.inv.SiteRouters(ctx, "net_default")
	if err != nil {
		t.Fatal(err)
	}
	put(tec, "k1", ``, http.StatusConflict, "place_required")
	put(tec, "k1", `,"place":{"new_name":"  "}`, http.StatusBadRequest, "bad_name")
	put(tec, "k1", `,"place":{"network_id":"net_default","replaces":"`+rs[0].ID+`"}`, http.StatusForbidden, "forbidden")
	put(tec, "k1", `,"place":{"network_id":"`+other+`"}`, http.StatusNotFound, "not_found")
	tata := put(tec, "k1", `,"place":{"new_name":" Rede Tata "}`, http.StatusOK, "").PlacedIn
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(tec)))
	if i := slices.IndexFunc(me.Networks, func(n NetworkRole) bool { return n.ID == tata }); i < 0 || me.Networks[i].Name != "Rede Tata" || me.Networks[i].Role != "technician" {
		t.Fatalf("redes do técnico = %+v", me.Networks)
	}
	if l := decode[ScanAuthResponse](t, env.do(http.MethodGet, "/api/networks/"+tata+"/scan-auth", "", withCookie(tec))); l.Elsewhere || len(l.Networks) != 1 {
		t.Fatalf("na rede nova = %+v", l)
	}
	see("k2")
	l = decode[ScanAuthResponse](t, env.do(http.MethodGet, "/api/networks/"+tata+"/scan-auth", "", withCookie(tec)))
	if !l.Elsewhere || len(l.Networks) != 2 || l.Networks[0].Key != "k2" || !l.Networks[0].Here || l.Networks[0].NetworkID != "net_default" {
		t.Fatalf("pergunta vista da rede visitada = %+v", l)
	}
	if l := put(dono, "k2", `,"place":{"network_id":"net_default","replaces":"`+rs[0].ID+`"}`, http.StatusOK, ""); l.PlacedIn != "net_default" || l.Elsewhere {
		t.Fatalf("roteador trocado = %+v", l)
	}
}

// Quem autorizou a varredura disse não ao envio: Analisar e Scan ativo param
// antes de qualquer dado sair.
func TestAINotAuthorized(t *testing.T) {
	env, _ := newAnalysisAPI(t)
	c := env.login("admin", adminPass)
	devs := decode[struct {
		Devices []inventory.Device `json:"devices"`
	}](t, env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(c)))
	dev := devs.Devices[0].ID
	if _, err := env.db.ExecContext(context.Background(), `INSERT INTO scan_authorizations (network_id, router_key, status, ai_allowed, created_at)
		SELECT r.network_id, r.router_key, 'authorized', 0, '2027-01-01' FROM devices d JOIN routers r ON r.id = d.router_id WHERE d.id = ?`, dev); err != nil {
		t.Fatal(err)
	}
	rec := env.do(http.MethodPost, "/api/devices/"+dev+"/analysis", `{"lang":"pt"}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "ai_not_authorized" {
		t.Fatalf("analisar: %d %s", rec.Code, rec.Body.String())
	}
}
