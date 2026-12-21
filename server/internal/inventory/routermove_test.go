package inventory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const newGwMAC = "66:77:88:99:aa:bb"

// scanGW ingere uma rodada atrás do roteador com o MAC gw.
func (te *tenv) scanGW(gw string, devs ...proto.ScanDevice) {
	te.t.Helper()
	te.now = te.now.Add(10 * time.Minute)
	te.seq++
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		CIDRs: []string{"192.168.0.0/24"},
		Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.0.0/24", AgentIP: "192.168.0.2",
			GatewayIP: "192.168.0.1", GatewayMAC: gw, Swept: true, Devices: devs}}}
	te.ingest(proto.KindScan, "res_gw_"+time.Duration(te.seq).String(), te.now, sr)
}

func (te *tenv) routers(net string) []SiteRouter {
	te.t.Helper()
	list, err := te.e.SiteRouters(ctx, net)
	if err != nil {
		te.t.Fatal(err)
	}
	return list
}

func (te *tenv) activeDevices(routerID string) map[string]string {
	te.t.Helper()
	rows, err := te.db.QueryContext(ctx, `SELECT d.id, m.mac FROM devices d JOIN device_macs m ON m.device_id = d.id
		WHERE d.router_id = ? AND d.merged_into IS NULL`, routerID)
	if err != nil {
		te.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, mac string
		if err := rows.Scan(&id, &mac); err != nil {
			te.t.Fatal(err)
		}
		out[mac] = id
	}
	return out
}

// Roteador trocado: o novo aparece como pendente; "Substituiu outro" junta os
// aparelhos pelo MAC no registro antigo (mesmo id, com histórico) e o antigo
// passa a ser achado pelo MAC do novo.
func TestReplaceRouter(t *testing.T) {
	te := newTest(t)
	te.scanGW(gwMAC, dev("192.168.0.10", "aa:00:00:00:00:01"), dev("192.168.0.11", "aa:00:00:00:00:02"))
	list := te.routers(DefaultNetwork)
	if len(list) != 1 || list[0].Pending {
		t.Fatalf("primeiro roteador do local deveria entrar confirmado: %+v", list)
	}
	oldID := list[0].ID
	oldA := te.activeDevices(oldID)["aa:00:00:00:00:01"]
	if _, err := te.e.SetRouterNickname(ctx, DefaultNetwork, oldID, "Casa"); err != nil {
		t.Fatal(err)
	}

	te.scanGW(newGwMAC, dev("192.168.0.20", "aa:00:00:00:00:01"), dev("192.168.0.21", "aa:00:00:00:00:03"))
	list = te.routers(DefaultNetwork)
	if len(list) != 2 {
		t.Fatalf("roteador novo não criado: %+v", list)
	}
	var newID string
	for _, r := range list {
		if r.Pending {
			newID = r.ID
		}
	}
	if newID == "" || newID == oldID {
		t.Fatalf("roteador novo deveria ficar pendente: %+v", list)
	}

	if _, err := te.e.ReplaceRouter(ctx, DefaultNetwork, oldID, oldID); !errors.Is(err, ErrConflict) {
		t.Fatalf("mesmo roteador: %v", err)
	}
	if _, err := te.e.ReplaceRouter(ctx, "net_outro", newID, oldID); !errors.Is(err, ErrRouterNotFound) {
		t.Fatalf("outro local: %v", err)
	}
	res, err := te.e.ReplaceRouter(ctx, DefaultNetwork, newID, oldID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Merged != 1 || res.Moved != 1 || res.NewKey != newGwMAC || res.OldKey != gwMAC {
		t.Fatalf("resultado = %+v", res)
	}
	list = te.routers(DefaultNetwork)
	if len(list) != 1 || list[0].ID != oldID || list[0].GatewayMAC != newGwMAC || list[0].Pending || list[0].Nickname != "Casa" {
		t.Fatalf("antigo deveria ficar com o MAC novo e o apelido: %+v", list)
	}
	devs := te.activeDevices(oldID)
	if len(devs) != 3 || devs["aa:00:00:00:00:01"] != oldA {
		t.Fatalf("aparelhos depois da mescla = %+v (A antigo %s)", devs, oldA)
	}
	if h := te.history(oldA); !slices.ContainsFunc(h, func(l string) bool { return strings.HasPrefix(l, EventMerged+" ") }) {
		t.Fatalf("histórico de A sem a mescla: %v", h)
	}

	// A próxima rodada pelo roteador novo cai no registro antigo.
	te.scanGW(newGwMAC, dev("192.168.0.20", "aa:00:00:00:00:01"))
	if list = te.routers(DefaultNetwork); len(list) != 1 {
		t.Fatalf("rodada seguinte criou outro roteador: %+v", list)
	}
	if got := te.activeDevices(oldID)["aa:00:00:00:00:01"]; got != oldA {
		t.Fatalf("A virou outro aparelho: %s", got)
	}
}

// Mover para outra rede: o roteador vai com aparelhos e achados; o agente
// continua no local dele, mas passa a atender o destino (dados seguem o
// roteador) e as próximas rodadas caem no destino.
func TestMoveRouter(t *testing.T) {
	te := newTest(t)
	te.scanGW(gwMAC, dev("192.168.0.10", "aa:00:00:00:00:01"))
	rid := te.routers(DefaultNetwork)[0].ID
	dest, err := te.e.CreateSite(ctx, "Loja Centro")
	if err != nil {
		t.Fatal(err)
	}
	devID := te.activeDevices(rid)["aa:00:00:00:00:01"]
	if _, err := te.db.ExecContext(ctx, `INSERT INTO findings (network_id, device_id, rule_key, target, severity, confidence, source,
		status, first_seen_at, last_seen_at) VALUES (?, ?, 'telnet', '', 'high', 'certain', 'ports', 'open', 'x', 'x')`,
		DefaultNetwork, devID); err != nil {
		t.Fatal(err)
	}

	if _, err := te.e.MoveRouter(ctx, DefaultNetwork, rid, DefaultNetwork); !errors.Is(err, ErrSameNetwork) {
		t.Fatalf("mesmo local: %v", err)
	}
	if _, err := te.e.MoveRouter(ctx, DefaultNetwork, rid, "net_nao_existe"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destino inexistente: %v", err)
	}
	if _, err := te.e.MoveRouter(ctx, DefaultNetwork, rid, dest); err != nil {
		t.Fatal(err)
	}
	if len(te.routers(DefaultNetwork)) != 0 || len(te.routers(dest)) != 1 {
		t.Fatal("roteador não mudou de local")
	}
	var fnet string
	if err := te.db.QueryRowContext(ctx, `SELECT network_id FROM findings WHERE device_id = ?`, devID).Scan(&fnet); err != nil || fnet != dest {
		t.Fatalf("achado ficou em %q (%v)", fnet, err)
	}

	agents, err := te.e.ServingAgents(ctx, dest)
	if err != nil || len(agents) != 1 || agents[0].ID != agentID || agents[0].NetworkID != DefaultNetwork {
		t.Fatalf("agente que enxerga o roteador deveria atender o destino: %+v (%v)", agents, err)
	}
	nets, err := te.e.AgentNetworks(ctx, agentID)
	if err != nil || !slices.Equal(nets, []string{DefaultNetwork, dest}) {
		t.Fatalf("AgentNetworks = %v (%v)", nets, err)
	}
	targets, err := te.e.ManualProbeTargets(ctx, agentID, DefaultNetwork, "")
	if err != nil || len(targets) != 0 {
		t.Fatalf("sondagem do local de origem não deveria pegar o roteador movido: %v (%v)", targets, err)
	}

	te.scanGW(gwMAC, dev("192.168.0.10", "aa:00:00:00:00:01"), dev("192.168.0.12", "aa:00:00:00:00:02"))
	if len(te.routers(DefaultNetwork)) != 0 {
		t.Fatal("rodada seguinte recriou o roteador na origem")
	}
	if r := te.routers(dest); len(r) != 1 || r[0].Devices != 2 {
		t.Fatalf("rodada seguinte deveria cair no destino: %+v", r)
	}
}

// Um agente com duas VLANs (AGENT_SCOPES): cada escopo vira um roteador, com a
// interface e o ID da VLAN. Os dois chegam na primeira rodada do local, então
// nenhum gera o aviso "Roteador novo"; uma VLAN que aparece depois gera.
func TestAgentScopesVLAN(t *testing.T) {
	te := newTest(t)
	te.now = te.now.Add(10 * time.Minute)
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		CIDRs: []string{"192.168.0.0/24", "192.168.20.0/24"},
		Scopes: []proto.ScanScope{
			{Interface: "eth0", Subnet: "192.168.0.0/24", AgentIP: "192.168.0.2", GatewayIP: "192.168.0.1", GatewayMAC: gwMAC, Swept: true,
				Devices: []proto.ScanDevice{dev("192.168.0.10", "aa:00:00:00:00:01")}},
			{Interface: "eth0.20", VLANID: 20, Subnet: "192.168.20.0/24", AgentIP: "192.168.20.2", GatewayIP: "192.168.20.1",
				GatewayMAC: newGwMAC, Swept: true, Devices: []proto.ScanDevice{dev("192.168.20.30", "aa:00:00:00:00:02")}},
		}}
	te.ingest(proto.KindScan, "res_vlan", te.now, sr)
	list := te.routers(DefaultNetwork)
	if len(list) != 2 {
		t.Fatalf("roteadores = %+v", list)
	}
	byIface := map[string]SiteRouter{}
	for _, r := range list {
		if len(r.Scopes) != 1 || r.Scopes[0].AgentID != agentID {
			t.Fatalf("escopos de %s = %+v", r.ID, r.Scopes)
		}
		byIface[r.Scopes[0].Interface] = r
	}
	if v := byIface["eth0.20"]; v.Scopes[0].VLANID != 20 || v.Subnet != "192.168.20.0/24" || v.Devices != 1 {
		t.Fatalf("VLAN 20 = %+v", v)
	}
	if v := byIface["eth0"]; v.Scopes[0].VLANID != 0 {
		t.Fatalf("eth0 não é VLAN: %+v", v)
	}
	for _, r := range list {
		if r.Pending {
			t.Fatalf("roteador da primeira rodada não deveria gerar aviso: %+v", r)
		}
	}
	te.scanGW("12:34:56:78:9a:bc", dev("192.168.0.50", "aa:00:00:00:00:09"))
	pending := 0
	for _, r := range te.routers(DefaultNetwork) {
		if r.Pending {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("roteador que aparece depois deveria gerar o aviso: %d pendentes", pending)
	}
}

// scanAs ingere uma rodada do agente agent em 192.168.1.0/24, atrás de gw.
func (te *tenv) scanAs(agent, gw string, devs ...proto.ScanDevice) {
	te.t.Helper()
	te.now = te.now.Add(10 * time.Minute)
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		CIDRs: []string{"192.168.1.0/24"},
		Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.1.0/24", AgentIP: "192.168.1.2",
			GatewayIP: "192.168.1.1", GatewayMAC: gw, Swept: true, Devices: devs}}}
	raw, err := json.Marshal(sr)
	if err != nil {
		te.t.Fatal(err)
	}
	if _, err := te.e.Ingest(ctx, agent, &proto.Result{ResultID: proto.NewID("res"), Kind: proto.KindScan,
		ObservedAt: te.now.UnixMilli(), Data: raw}); err != nil {
		te.t.Fatal(err)
	}
}

// twoSites cria dois locais com um agente em cada (agt_a e agt_b).
func (te *tenv) twoSites() (a, b string) {
	te.t.Helper()
	for _, s := range []struct {
		agent string
		net   *string
	}{{"agt_a", &a}, {"agt_b", &b}} {
		id, err := te.e.CreateSite(ctx, "Local de "+s.agent)
		if err != nil {
			te.t.Fatal(err)
		}
		*s.net = id
		if err := te.e.AgentEnrolledIn(ctx, s.agent, id, "h", "v", ""); err != nil {
			te.t.Fatal(err)
		}
	}
	return a, b
}

// Dois clientes com a mesma identificação de roteador (sub-rede igual sem MAC,
// MAC virtual de VRRP ou MAC informado por um agente comprometido) nunca se
// misturam: cada agente só escreve no próprio local.
func TestSameRouterKeyInTwoSitesStaysSeparate(t *testing.T) {
	for name, gw := range map[string]string{"sem MAC": "", "MAC repetido": "00:00:5e:00:01:01"} {
		t.Run(name, func(t *testing.T) {
			te := newTest(t)
			a, b := te.twoSites()
			te.scanAs("agt_a", gw, dev("192.168.1.10", "aa:00:00:00:00:01"))
			for range 3 {
				te.scanAs("agt_b", gw, dev("192.168.1.50", "bb:00:00:00:00:01"))
			}
			ra, rb := te.routers(a), te.routers(b)
			if len(ra) != 1 || len(rb) != 1 || ra[0].ID == rb[0].ID || ra[0].Devices != 1 || rb[0].Devices != 1 {
				t.Fatalf("roteadores: A=%+v B=%+v, quer um em cada local com 1 aparelho", ra, rb)
			}
			if st, _ := te.state(te.activeDevices(ra[0].ID)["aa:00:00:00:00:01"]); st == "absent" {
				t.Fatal("rodada de B marcou aparelho de A como ausente")
			}
			for net, agent := range map[string]string{a: "agt_a", b: "agt_b"} {
				list, err := te.e.ServingAgents(ctx, net)
				if err != nil || len(list) != 1 || list[0].ID != agent {
					t.Fatalf("agentes que atendem %s = %+v (%v), quer só %s", net, list, err, agent)
				}
			}
			targets, err := te.e.ProbeTargets(ctx, "agt_a", time.Hour)
			if err != nil || !slices.Equal(targets, []string{"192.168.1.10"}) {
				t.Fatalf("alvos do agente A = %v (%v)", targets, err)
			}
		})
	}
}

// Depois de "Mover para outra rede", qualquer agente do local de origem segue
// alimentando o roteador, também um pareado de novo ou um segundo agente.
func TestMovedRouterFollowsSiteAgents(t *testing.T) {
	te := newTest(t)
	a, b := te.twoSites()
	te.scanAs("agt_a", gwMAC, dev("192.168.1.10", "aa:00:00:00:00:01"))
	if _, err := te.e.MoveRouter(ctx, a, te.routers(a)[0].ID, b); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AgentEnrolledIn(ctx, "agt_a2", a, "h", "v", ""); err != nil {
		t.Fatal(err)
	}
	te.scanAs("agt_a2", gwMAC, dev("192.168.1.10", "aa:00:00:00:00:01"), dev("192.168.1.11", "aa:00:00:00:00:02"))
	te.scanAs("agt_b", gwMAC, dev("192.168.1.10", "aa:00:00:00:00:01"), dev("192.168.1.11", "aa:00:00:00:00:02"))
	if ra, rb := te.routers(a), te.routers(b); len(ra) != 0 || len(rb) != 1 || rb[0].Devices != 2 {
		t.Fatalf("A=%+v B=%+v, quer tudo no destino", ra, rb)
	}
}

// Mover para um local que já tem roteador com a mesma identificação é
// recusado, sem mudar nada: juntar os dois misturaria clientes.
func TestMoveRouterToSiteWithSameKey(t *testing.T) {
	te := newTest(t)
	a, b := te.twoSites()
	te.scanAs("agt_a", "", dev("192.168.1.10", "aa:00:00:00:00:01"))
	te.scanAs("agt_b", "", dev("192.168.1.50", "bb:00:00:00:00:01"))
	if _, err := te.e.MoveRouter(ctx, a, te.routers(a)[0].ID, b); !errors.Is(err, ErrRouterExists) {
		t.Fatalf("mover: %v, quer ErrRouterExists", err)
	}
	if len(te.routers(a)) != 1 || len(te.routers(b)) != 1 {
		t.Fatal("a recusa mudou os roteadores")
	}
}

// "Substituiu outro" num roteador que foi movido mantém a origem autorizada.
func TestReplaceMovedRouterKeepsSource(t *testing.T) {
	te := newTest(t)
	a, b := te.twoSites()
	te.scanAs("agt_b", gwMAC, dev("192.168.1.50", "bb:00:00:00:00:01"))
	old := te.routers(b)[0].ID
	te.scanAs("agt_a", newGwMAC, dev("192.168.1.10", "aa:00:00:00:00:01"))
	moved := te.routers(a)[0].ID
	if _, err := te.e.MoveRouter(ctx, a, moved, b); err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.ReplaceRouter(ctx, b, moved, old); err != nil {
		t.Fatal(err)
	}
	te.scanAs("agt_a", newGwMAC, dev("192.168.1.10", "aa:00:00:00:00:01"))
	if ra, rb := te.routers(a), te.routers(b); len(ra) != 0 || len(rb) != 1 || rb[0].ID != old {
		t.Fatalf("A=%+v B=%+v", ra, rb)
	}
}
