package api

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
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
	ok := `{"keys":["k1"],"allow":true,"declared":true,"basis":"written","authorized_by":"Ana, gerente","reference":"e-mail 3/1","ai_allowed":false}`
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
