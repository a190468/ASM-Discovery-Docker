package inventory

import (
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) isolation(r proto.IsolationResult) {
	te.t.Helper()
	te.now = te.now.Add(time.Minute)
	te.seq++
	r.StartedAt, r.FinishedAt = te.now.UnixMilli(), te.now.UnixMilli()
	te.ingest(proto.KindIsolation, "res_iso_"+time.Duration(te.seq).String(), te.now, r)
}

func (te *tenv) isoView() *IsolationView {
	te.t.Helper()
	v, err := te.e.Isolation(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	return v
}

func TestIsolationFlow(t *testing.T) {
	te := newTest(t)
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_0", ""); err == nil {
		t.Fatal("sem aparelhos deveria falhar")
	}
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"))
	te.probe([]int{80, 554, 9100, 8080}, nil,
		proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80, 554, 8080, 9100}})

	// Detectar: interface de visitantes em outra rede.
	te.isolation(proto.IsolationResult{TestID: "d1", DetectOnly: true, Interface: "wlan1", GuestIP: "192.168.20.50",
		GuestSubnet: "192.168.20.0/24", GuestGatewayIP: "192.168.20.1", GuestGatewayMAC: "02:00:00:00:00:20"})
	v := te.isoView()
	if v.Detect == nil || v.Detect.State != GuestStateOther || v.Targets != 3 || v.Last != nil {
		t.Fatalf("detectar: %+v %+v", v, v.Detect)
	}

	targets, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "Casa_Visitas")
	if err != nil {
		t.Fatal(err)
	}
	// Roteador principal primeiro (80, 443); o gateway não se repete como aparelho; até 3 portas por aparelho.
	if len(targets) != 3 || targets[0].IP != "192.168.0.1" || !slices.Equal(targets[0].Ports, []int{80, 443}) ||
		targets[1].IP != "192.168.0.10" || !slices.Equal(targets[1].Ports, []int{80, 554, 8080}) {
		t.Fatalf("alvos: %+v", targets)
	}
	if !te.isoView().Running {
		t.Fatal("deveria estar rodando")
	}
	// Vaza: a impressora responde ao ping e na 9100? não foi testada; responde na 80.
	te.isolation(proto.IsolationResult{TestID: "iso_1", Interface: "wlan1", GuestIP: "192.168.20.50", GuestSubnet: "192.168.20.0/24",
		GuestGatewayIP: "192.168.20.1", GuestGatewayMAC: "02:00:00:00:00:20", Targets: []proto.IsolationTargetResult{
			{IP: "192.168.0.1"}, {IP: "192.168.0.10", Ping: true, Open: []int{80}, Skipped: []int{554}}, {IP: "192.168.0.11"}}})
	v = te.isoView()
	if v.Running || v.Last == nil || v.Last.Result != IsolationLeaks || v.Last.Tested != 3 || v.Last.Reachable != 1 || v.Last.GuestName != "Casa_Visitas" {
		t.Fatalf("vaza: %+v", v.Last)
	}
	if r := v.Last.Rows[1]; r.Verdict != VerdictReached || !slices.Equal(r.Tested, []int{80, 8080}) {
		t.Fatalf("linha: %+v", r)
	}
	if got := te.finding(""); got == "" {
		t.Log("(sem helper por aparelho)")
	}
	var status, severity, confidence string
	if err := te.db.QueryRowContext(ctx, `SELECT status, severity, confidence FROM findings WHERE rule_key = ?`, RuleGuestLeak).
		Scan(&status, &severity, &confidence); err != nil || status != "open" || severity != "high" || confidence != "high" {
		t.Fatalf("achado: %s %s %s %v", status, severity, confidence, err)
	}

	// "Não tem rede de visitantes" e depois um teste isolado: resolve o achado e limpa o "não se aplica".
	if err := te.e.SetGuestNA(ctx, DefaultNetwork, "cliente não recebe visitas", "admin"); err != nil {
		t.Fatal(err)
	}
	if te.isoView().NA == nil {
		t.Fatal("não se aplica não gravado")
	}
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_2", ""); err != nil {
		t.Fatal(err)
	}
	te.isolation(proto.IsolationResult{TestID: "iso_old", Interface: "wlan1", GuestSubnet: "192.168.20.0/24"}) // pedido antigo: ignorado
	if te.isoView().Last.TestID != "iso_1" {
		t.Fatal("resposta de pedido antigo gravada")
	}
	te.isolation(proto.IsolationResult{TestID: "iso_2", Interface: "wlan1", GuestIP: "192.168.20.50", GuestSubnet: "192.168.20.0/24",
		GuestGatewayMAC: "02:00:00:00:00:20", Targets: []proto.IsolationTargetResult{{IP: "192.168.0.1"}, {IP: "192.168.0.10"}, {IP: "192.168.0.11"}}})
	v = te.isoView()
	if v.Last.Result != IsolationIsolated || v.NA != nil {
		t.Fatalf("isolada: %+v %+v", v.Last, v.NA)
	}
	if err := te.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE rule_key = ?`, RuleGuestLeak).Scan(&status); err != nil || status != "resolved" {
		t.Fatalf("achado não resolvido: %s %v", status, err)
	}
}

func TestIsolationSameSubnetAndOffline(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"))
	// .11 some por duas rodadas: ausente.
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}}, dev("192.168.0.10", "00:aa:00:00:00:10"))
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}}, dev("192.168.0.10", "00:aa:00:00:00:10"))

	// Mesma faixa e mesmo gateway: a "interface de visitantes" está na rede principal.
	te.isolation(proto.IsolationResult{TestID: "d1", DetectOnly: true, Interface: "wlan1", GuestSubnet: "192.168.0.0/24", GuestGatewayMAC: gwMAC})
	if s := te.isoView().Detect.State; s != GuestStateMain {
		t.Fatalf("estado: %s", s)
	}
	// Mesma faixa, outro roteador.
	te.isolation(proto.IsolationResult{TestID: "d2", DetectOnly: true, Interface: "wlan1", GuestSubnet: "192.168.0.0/24",
		GuestGatewayIP: "192.168.0.1", GuestGatewayMAC: "02:00:00:00:00:99"})
	if s := te.isoView().Detect.State; s != GuestStateSame {
		t.Fatalf("estado: %s", s)
	}
	targets, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range targets {
		if tg.IP == "192.168.0.1" && len(tg.Ports) == 2 {
			t.Fatal("mesma faixa não testa o roteador principal pela página")
		}
	}
	// .10 responde, mas com outro MAC: é outro aparelho na rede de visitantes. .11 estava fora do ar.
	te.isolation(proto.IsolationResult{TestID: "iso_1", Interface: "wlan1", GuestSubnet: "192.168.0.0/24", GuestGatewayMAC: "02:00:00:00:00:99",
		Targets: []proto.IsolationTargetResult{{IP: "192.168.0.10", Ping: true, SeenMAC: "02:00:00:00:00:10"}, {IP: "192.168.0.11"}}})
	v := te.isoView()
	verdicts := map[string]string{}
	for _, r := range v.Last.Rows {
		verdicts[r.IP] = r.Verdict
	}
	if verdicts["192.168.0.10"] != VerdictOther || verdicts["192.168.0.11"] != VerdictOffline || !v.Last.SameSubnet || v.Last.Result != IsolationIsolated {
		t.Fatalf("mesma faixa: %+v %+v", verdicts, v.Last)
	}
}
