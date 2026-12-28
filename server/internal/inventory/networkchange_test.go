package inventory

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// scanNet ingere uma rodada da placa eth0 na rede prefix (ex.: "10.0.0").
func (te *tenv) scanNet(prefix, gw string, devs ...proto.ScanDevice) {
	te.t.Helper()
	te.now = te.now.Add(10 * time.Minute)
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: prefix + ".0/24", AgentIP: prefix + ".2",
			GatewayIP: prefix + ".1", GatewayMAC: gw, Swept: true, Devices: devs}}}
	te.ingest(proto.KindScan, proto.NewID("res"), te.now, sr)
}

// Computador do agente levado para outra rede e trazido de volta, sem ficar
// offline: os aparelhos da rede onde ele não está continuam online no banco,
// mas não podem virar alvo (um só fora das sub-redes atuais faz o agente
// recusar o comando inteiro).
func TestTargetsFollowAgentNetwork(t *testing.T) {
	te := newTest(t)
	home := func() { te.scanNet("192.168.0", gwMAC, dev("192.168.0.10", "aa:00:00:00:00:01")) }
	away := func() { te.scanNet("10.0.0", newGwMAC, dev("10.0.0.20", "bb:00:00:00:00:01")) }

	check := func(step, want string) {
		t.Helper()
		for name, f := range map[string]func() ([]string, error){
			"sondagem automática": func() ([]string, error) { return te.e.ProbeTargets(ctx, agentID, time.Hour) },
			"Sondar portas":       func() ([]string, error) { return te.e.ManualProbeTargets(ctx, agentID, DefaultNetwork, "") },
		} {
			if ips, err := f(); err != nil || !slices.Equal(ips, []string{want}) {
				t.Errorf("%s: %s = %v (%v), quer só %s", step, name, ips, err, want)
			}
		}
		tasks, _, err := te.e.RiskTasks(ctx, agentID)
		if err != nil {
			t.Fatal(err)
		}
		net := want[:strings.LastIndex(want, ".")+1]
		for _, task := range tasks {
			if !strings.HasPrefix(task.IP, net) {
				t.Errorf("%s: checagem de risco fora da rede atual: %+v", step, task)
			}
		}
	}

	home()
	for _, ip := range []string{"192.168.0.10", "10.0.0.20"} {
		if ip == "10.0.0.20" {
			away()
		}
		if _, err := te.db.ExecContext(ctx, `INSERT INTO port_states (device_id, proto, port, state, first_open_at, last_checked_at)
			SELECT id, 'tcp', 23, 'open', ?, ? FROM devices WHERE current_ip = ?`, te.e.nowStr(), te.e.nowStr(), ip); err != nil {
			t.Fatal(err)
		}
	}
	check("na outra rede", "10.0.0.20")
	if n := te.count(`SELECT COUNT(*) FROM devices WHERE presence_state IN ('new','online')`); n != 2 {
		t.Fatalf("aparelhos online = %d, quer os 2 (senão o teste não prova nada)", n)
	}
	home()
	check("de volta", "192.168.0.10")
}

// Agente em duas redes ao mesmo tempo (duas placas ou VLANs): as duas valem.
func TestTargetsCoverAllCurrentScopes(t *testing.T) {
	te := newTest(t)
	te.now = te.now.Add(time.Minute)
	te.ingest(proto.KindScan, "res_duas", te.now, proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(),
		FinishedAt: te.now.UnixMilli(), Scopes: []proto.ScanScope{
			{Interface: "eth0", Subnet: "192.168.0.0/24", GatewayIP: "192.168.0.1", GatewayMAC: gwMAC, Swept: true,
				Devices: []proto.ScanDevice{dev("192.168.0.10", "aa:00:00:00:00:01")}},
			{Interface: "eth0.20", Subnet: "10.0.0.0/24", GatewayIP: "10.0.0.1", GatewayMAC: newGwMAC, Swept: true,
				Devices: []proto.ScanDevice{dev("10.0.0.20", "bb:00:00:00:00:01")}}}})
	ips, err := te.e.ProbeTargets(ctx, agentID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ips, []string{"10.0.0.20", "192.168.0.10"})
}

// AgentHere segue a rede da última varredura do agente online: não vale para o
// roteador movido onde ele já esteve, nem com o agente offline.
func TestSitesAgentHere(t *testing.T) {
	te := newTest(t)
	other, err := te.e.CreateSite(ctx, "Outro")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.db.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, created_at) VALUES ('usr_x', 'x', 'x', 'agora')`); err != nil {
		t.Fatal(err)
	}
	if _, err := te.db.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
		SELECT 'usr_x', id, 'admin', 'agora' FROM networks WHERE id IN (?, ?)`, DefaultNetwork, other); err != nil {
		t.Fatal(err)
	}
	check := func(step string, want ...string) {
		t.Helper()
		sites, err := te.e.Sites(ctx, "usr_x")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range sites {
			if s.AgentHere {
				got = append(got, s.ID)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: agente em %v, quer %v", step, got, want)
		}
	}
	home := func() { te.scanNet("192.168.0", gwMAC, dev("192.168.0.10", "aa:00:00:00:00:01")) }
	away := func() { te.scanNet("10.0.0", newGwMAC, dev("10.0.0.20", "bb:00:00:00:00:01")) }

	check("antes de varrer", DefaultNetwork)
	home()
	away()
	for _, r := range te.routers(DefaultNetwork) {
		if r.GatewayMAC == newGwMAC {
			if _, err := te.e.MoveRouter(ctx, DefaultNetwork, r.ID, other); err != nil {
				t.Fatal(err)
			}
		}
	}
	check("na outra rede", other)
	home()
	check("de volta", DefaultNetwork)
	if _, err := te.db.ExecContext(ctx, `UPDATE agents SET status = 'offline'`); err != nil {
		t.Fatal(err)
	}
	check("agente offline")
}
