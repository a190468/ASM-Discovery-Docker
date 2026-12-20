package inventory

import (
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
