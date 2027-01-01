package inventory_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

const (
	tripSubnet = "192.168.15."
	homeSubnet = "192.168.68."
)

// ingest grava uma varredura de uma faixa /24, com um aparelho por MAC.
func ingest(t *testing.T, e *inventory.Engine, at time.Time, agent, subnet, gw string, macs ...string) {
	t.Helper()
	sc := proto.ScanScope{Interface: "eth0", Subnet: subnet + "0/24", AgentIP: subnet + "2", GatewayIP: subnet + "1", GatewayMAC: gw, Swept: true}
	for i, m := range macs {
		sc.Devices = append(sc.Devices, proto.ScanDevice{IP: subnet + string(rune('5'+i)), MAC: m})
	}
	raw := mustJSON(t, proto.ScanResult{ScanID: "s", StartedAt: at.UnixMilli(), FinishedAt: at.UnixMilli(), CIDRs: []string{sc.Subnet}, Scopes: []proto.ScanScope{sc}})
	if _, err := e.Ingest(t.Context(), agent, &proto.Result{ResultID: proto.NewID("res"), Kind: proto.KindScan, ObservedAt: at.UnixMilli(), Data: raw}); err != nil {
		t.Fatal(err)
	}
}

// twoRanges: o computador varreu a rede da viagem e depois a de casa, tudo na
// mesma rede. Devolve os roteadores pela faixa.
func twoRanges(t *testing.T, e *inventory.Engine) (agent string, at time.Time) {
	t.Helper()
	agent, at = proto.NewID("agt"), time.Now().UTC().Add(-time.Hour)
	ingest(t, e, at, agent, tripSubnet, "78:e9:cf:75:1a:20", "20:00:00:00:00:01", "20:00:00:00:00:02")
	ingest(t, e, at.Add(time.Minute), agent, homeSubnet, "aa:aa:aa:00:00:01", "10:00:00:00:00:01", "10:00:00:00:00:02", "10:00:00:00:00:03")
	return agent, at.Add(time.Minute)
}

func router(t *testing.T, e *inventory.Engine, net, subnet string) inventory.SiteRouter {
	t.Helper()
	list, err := e.SiteRouters(t.Context(), net)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Subnet == subnet+"0/24" {
			return r
		}
	}
	t.Fatalf("sem a faixa %s em %+v", subnet, list)
	return inventory.SiteRouter{}
}

func TestDeleteRouterRemovesOnlyThatRange(t *testing.T) {
	ctx := t.Context()
	e, db := install(t)
	owner(t, db)
	agent, at := twoRanges(t, e)
	trip, home := router(t, e, inventory.DefaultNetwork, tripSubnet), router(t, e, inventory.DefaultNetwork, homeSubnet)

	// A faixa que o agente está vendo voltaria: recusa sem mudar nada.
	if !home.InUse || trip.InUse {
		t.Fatalf("in_use: casa %v, viagem %v", home.InUse, trip.InUse)
	}
	before := content(t, e, inventory.DefaultNetwork)
	if _, err := e.DeleteRouter(ctx, inventory.DefaultNetwork, home.ID); !errors.Is(err, inventory.ErrRouterInUse) {
		t.Fatalf("faixa em uso: %v", err)
	}
	if _, err := e.DeleteRouter(ctx, "net_outra", trip.ID); !errors.Is(err, inventory.ErrRouterNotFound) {
		t.Fatalf("faixa de outra rede: %v", err)
	}
	if content(t, e, inventory.DefaultNetwork) != before {
		t.Fatal("a recusa mudou a rede")
	}

	homeRows := column(t, db, `SELECT h.id FROM device_history h JOIN devices d ON d.id = h.device_id WHERE d.router_id = ?`, home.ID)
	gone := append(column(t, db, `SELECT id FROM devices WHERE router_id = ?`, trip.ID), trip.ID)
	out, err := e.DeleteRouter(ctx, inventory.DefaultNetwork, trip.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Name != "192.168.15.0/24" || out.Devices != 2 || out.Events == 0 {
		t.Fatalf("resultado = %+v", out)
	}
	// Os eventos da rede são só de acréscimo e podem citar o roteador.
	for _, l := range leftovers(t, db, gone) {
		if !strings.HasPrefix(l, "network_events.") {
			t.Fatalf("sobrou %s", l)
		}
	}
	if n := count(t, db, `SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("referências quebradas = %d", n)
	}
	if n := count(t, db, `SELECT (SELECT COUNT(*) FROM networks WHERE name = '') + (SELECT COUNT(*) FROM deleted_networks)`); n != 0 {
		t.Fatal("a rede temporária ficou no banco")
	}
	after := column(t, db, `SELECT h.id FROM device_history h JOIN devices d ON d.id = h.device_id WHERE d.router_id = ?`, home.ID)
	if strings.Join(after, " ") != strings.Join(homeRows, " ") {
		t.Fatal("o histórico da outra faixa mudou")
	}
	if router(t, e, inventory.DefaultNetwork, homeSubnet).Pending {
		t.Fatal("com um roteador só, o aviso Roteador novo deveria sumir")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM device_history`); err == nil {
		t.Fatal("o histórico deixou de ser protegido")
	}
	// O agente segue varrendo a casa; a faixa removida não volta.
	ingest(t, e, at.Add(time.Minute), agent, homeSubnet, "aa:aa:aa:00:00:01", "10:00:00:00:00:01")
	if n := count(t, db, `SELECT COUNT(*) FROM routers`); n != 1 {
		t.Fatalf("roteadores = %d", n)
	}
}

// O caso da Rede Tata, resolvido na entrada: o arquivo traz duas faixas e só a
// da viagem é escolhida.
func TestImportOnlyChosenRanges(t *testing.T) {
	ctx := t.Context()
	src, _ := install(t)
	twoRanges(t, src)
	file := export(t, src, inventory.DefaultNetwork)

	pv, err := inventory.PreviewImport(bytes.NewReader(file))
	if err != nil || len(pv.Routers) != 2 {
		t.Fatalf("prévia = %+v %v", pv, err)
	}
	var tripID string
	for _, r := range pv.Routers {
		if want := map[string]int{"192.168.15.0/24": 2, "192.168.68.0/24": 3}[r.Subnet]; r.Devices != want {
			t.Fatalf("%s: %d aparelhos, quer %d", r.Subnet, r.Devices, want)
		}
		if r.Subnet == "192.168.15.0/24" {
			tripID = r.ID
		}
	}

	e, db := install(t)
	owner(t, db)
	if _, err := e.ImportNetwork(ctx, bytes.NewReader(file), "", false, "rtr_nada"); !errors.Is(err, inventory.ErrNoRouters) {
		t.Fatalf("faixa inexistente: %v", err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM devices`); n != 0 {
		t.Fatal("a recusa deixou aparelhos")
	}
	res, err := e.ImportNetwork(ctx, bytes.NewReader(file), "Rede Tata", false, tripID)
	if err != nil || res.Routers != 1 || res.Devices != 2 {
		t.Fatalf("importar: %+v %v", res, err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM device_history`); n != res.Events {
		t.Fatalf("histórico = %d, resultado diz %d", n, res.Events)
	}
	if router(t, e, res.ID, tripSubnet).Pending {
		t.Fatal("o aviso Roteador novo da origem veio junto")
	}
	if strings.Contains(content(t, e, res.ID), "192.168.68.") {
		t.Fatal("a faixa de casa veio junto")
	}
}
