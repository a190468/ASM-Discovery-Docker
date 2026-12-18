package inventory

import (
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// routerFindings devolve "regra alvo severidade status" dos achados do roteador.
func (te *tenv) routerFindings() []string {
	te.t.Helper()
	list, err := te.e.Findings(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	var out []string
	for _, f := range list {
		if f.RuleKey == RuleUPnPMap || f.RuleKey == RuleDNSUnknown {
			out = append(out, f.RuleKey+" "+f.Target+" "+f.Severity+" "+f.Status)
		}
	}
	sort.Strings(out)
	return out
}

func (te *tenv) router(id string, rr proto.RouterResult) {
	te.t.Helper()
	te.now = te.now.Add(time.Minute)
	if rr.GatewayIP == "" {
		rr.GatewayIP = "192.168.0.1"
	}
	te.ingest(proto.KindRouter, id, te.now, rr)
}

func TestClassifyDNS(t *testing.T) {
	for _, tc := range []struct {
		ip, ptr, status, reason string
	}{
		{"192.168.0.1", "", DNSOk, DNSReasonRouter},
		{"192.168.0.53", "", DNSOk, DNSReasonLAN},
		{"203.0.113.9", "", DNSOk, DNSReasonExpected},
		{"1.1.1.1", "", DNSOk, DNSReasonKnown},
		{"200.204.0.10", "dns1.telesp.vivo.com.br", DNSISP, DNSReasonISP},
		{"45.10.20.30", "", DNSUnknown, DNSReasonUnknown},
		{"45.10.20.31", "host.example.net", DNSUnknown, DNSReasonUnknown},
	} {
		c := ClassifyDNS(tc.ip, tc.ptr, "192.168.0.1", []string{"203.0.113.9"})
		if c.Status != tc.status || c.Reason != tc.reason {
			t.Errorf("%s: %+v", tc.ip, c)
		}
	}
	if c := ClassifyDNS("8.8.4.4", "", "192.168.0.1", nil); c.Name != "Google" {
		t.Errorf("nome: %+v", c)
	}
}

func TestRouterResultFindings(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.50", "00:aa:00:00:00:50"))
	gwDev := te.deviceByMAC(gwMAC)

	te.router("res_r1", proto.RouterResult{CheckID: "r1", GatewayIsDefault: true, UPnP: proto.UPnPYes, MapsDone: true,
		Maps: []proto.UPnPMapping{
			{ExternalPort: 37777, Protocol: "TCP", InternalPort: 37777, InternalClient: "192.168.0.50", Enabled: true, Description: "DVR"},
			{ExternalPort: 3074, Protocol: "UDP", InternalPort: 3074, InternalClient: "192.168.0.60", Enabled: true},
			{ExternalPort: 8080, Protocol: "TCP", InternalPort: 80, InternalClient: "192.168.0.61", Enabled: false},
		},
		DNS: &proto.RouterDNS{Source: proto.DNSSourceResolvConf, Servers: []proto.DNSServer{
			{IP: "192.168.0.1"}, {IP: "45.10.20.30"}, {IP: "200.204.0.10", PTR: "dns.vivo.com.br"},
		}}})
	eq(t, te.routerFindings(), []string{
		"dns_unknown 45.10.20.30 medium open",
		"upnp_map TCP 37777 high open",
		"upnp_map UDP 3074 medium open",
	})
	list, _ := te.e.Findings(ctx, DefaultNetwork)
	for _, f := range list {
		if f.RuleKey == RuleUPnPMap && f.DeviceID != gwDev {
			t.Fatalf("achado fora do gateway: %+v", f)
		}
	}

	// Lista incompleta: o que veio fica aberto, o resto não é resolvido.
	te.router("res_r2", proto.RouterResult{CheckID: "r2", UPnP: proto.UPnPYes, MapsDone: false,
		Maps: []proto.UPnPMapping{{ExternalPort: 3074, Protocol: "UDP", InternalPort: 3074, InternalClient: "192.168.0.60", Enabled: true}}})
	eq(t, te.routerFindings(), []string{
		"dns_unknown 45.10.20.30 medium open",
		"upnp_map TCP 37777 high open",
		"upnp_map UDP 3074 medium open",
	})

	// Lista completa sem a regra do DVR e DNS marcado como esperado: resolvidos.
	if _, err := te.db.ExecContext(ctx, `UPDATE routers SET expected_dns = '45.10.20.30'`); err != nil {
		t.Fatal(err)
	}
	te.router("res_r3", proto.RouterResult{CheckID: "r3", UPnP: proto.UPnPYes, MapsDone: true,
		Maps: []proto.UPnPMapping{{ExternalPort: 3074, Protocol: "UDP", InternalPort: 3074, InternalClient: "192.168.0.60", Enabled: true}},
		DNS:  &proto.RouterDNS{Source: proto.DNSSourceResolvConf, Servers: []proto.DNSServer{{IP: "45.10.20.30"}}}})
	eq(t, te.routerFindings(), []string{
		"dns_unknown 45.10.20.30 medium resolved",
		"upnp_map TCP 37777 high resolved",
		"upnp_map UDP 3074 medium open",
	})

	infos, err := te.e.RouterInfos(ctx, DefaultNetwork)
	if err != nil || len(infos) != 1 {
		t.Fatalf("%v %+v", err, infos)
	}
	ri := infos[0]
	if ri.Result == nil || ri.Result.CheckID != "r3" || ri.GatewayDeviceID != gwDev || len(ri.DNS) != 1 ||
		ri.DNS[0].Reason != DNSReasonExpected || len(ri.ExpectedDNS) != 1 {
		t.Fatalf("info: %+v", ri)
	}

	// Resultado mais antigo que o gravado (buffer) não muda nada.
	te.ingest(proto.KindRouter, "res_old", te.now.Add(-time.Hour), proto.RouterResult{CheckID: "old", GatewayIP: "192.168.0.1",
		MapsDone: true, Maps: []proto.UPnPMapping{}})
	infos, _ = te.e.RouterInfos(ctx, DefaultNetwork)
	if infos[0].Result.CheckID != "r3" {
		t.Fatalf("resultado antigo aplicado: %s", infos[0].Result.CheckID)
	}
	eq(t, te.routerFindings()[2:], []string{"upnp_map UDP 3074 medium open"})

	// Gateway que nenhum escopo do agente conhece: registrado sem aplicar.
	te.router("res_x", proto.RouterResult{CheckID: "x", GatewayIP: "10.9.9.1", MapsDone: true})
	if n := te.count(`SELECT COUNT(*) FROM results WHERE result_id = 'res_x'`); n != 1 {
		t.Fatalf("resultado não registrado: %d", n)
	}
}

func TestRouterTargets(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"))
	ts, err := te.e.RouterTargets(ctx, DefaultNetwork, "")
	if err != nil || len(ts) != 1 || ts[0].GatewayIP != "192.168.0.1" || len(ts[0].AgentIDs) != 1 || ts[0].AgentIDs[0] != agentID {
		t.Fatalf("%v %+v", err, ts)
	}
	ts, _ = te.e.RouterTargets(ctx, DefaultNetwork, "rtr_nao_existe")
	if len(ts) != 0 {
		t.Fatalf("%+v", ts)
	}
}

func TestExpectedDNSAndManual(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}})
	te.router("res_d1", proto.RouterResult{CheckID: "d1", GatewayIsDefault: true, UPnP: proto.UPnPNo,
		DNS: &proto.RouterDNS{Source: proto.DNSSourceResolvConf, Servers: []proto.DNSServer{{IP: "45.10.20.30"}}}})
	eq(t, te.routerFindings(), []string{"dns_unknown 45.10.20.30 medium open"})
	infos, _ := te.e.RouterInfos(ctx, DefaultNetwork)
	rid := infos[0].RouterID
	if infos[0].Manual["wps"] != "" || infos[0].Manual["wpa"] != "" {
		t.Fatalf("manual: %+v", infos[0].Manual)
	}

	if _, err := te.e.AddExpectedDNS(ctx, DefaultNetwork, rid, []string{"x"}); !errors.Is(err, ErrBadIP) {
		t.Fatalf("IP inválido: %v", err)
	}
	if _, err := te.e.AddExpectedDNS(ctx, DefaultNetwork, "rtr_outro", []string{"45.10.20.30"}); !errors.Is(err, ErrRouterNotFound) {
		t.Fatalf("roteador de outra rede: %v", err)
	}
	list, err := te.e.AddExpectedDNS(ctx, DefaultNetwork, rid, []string{"45.10.20.30"})
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", err, list)
	}
	eq(t, te.routerFindings(), []string{"dns_unknown 45.10.20.30 medium resolved"})
	infos, _ = te.e.RouterInfos(ctx, DefaultNetwork)
	if infos[0].DNS[0].Reason != DNSReasonExpected {
		t.Fatalf("dns: %+v", infos[0].DNS)
	}

	at, err := te.e.SetRouterManual(ctx, DefaultNetwork, rid, RouterManualWPS, true)
	if err != nil || at == "" {
		t.Fatalf("%v %q", err, at)
	}
	infos, _ = te.e.RouterInfos(ctx, DefaultNetwork)
	if infos[0].Manual["wps"] != at {
		t.Fatalf("manual: %+v", infos[0].Manual)
	}
	if _, err := te.e.SetRouterManual(ctx, DefaultNetwork, rid, RouterManualWPS, false); err != nil {
		t.Fatal(err)
	}
	infos, _ = te.e.RouterInfos(ctx, DefaultNetwork)
	if infos[0].Manual["wps"] != "" {
		t.Fatalf("desmarcar: %+v", infos[0].Manual)
	}
	if _, err := te.e.SetRouterManual(ctx, DefaultNetwork, rid, "wifi", true); err == nil {
		t.Fatal("item desconhecido aceito")
	}
}
