package inventory

import (
	"errors"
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
	got := map[string]string{}
	for _, r := range v.Last.Rows {
		got[r.IP] = r.Verdict
	}
	if got["192.168.0.10"] != VerdictOther || got["192.168.0.11"] != VerdictOffline || !v.Last.SameSubnet || v.Last.Result != IsolationIsolated {
		t.Fatalf("mesma faixa: %+v %+v", got, v.Last)
	}
}

// oneRouter prepara a rede do Deco: Wi-Fi de visitantes com a mesma faixa e o
// mesmo roteador da principal, e três aparelhos no ar.
func oneRouter(t *testing.T, ssid string) *tenv {
	t.Helper()
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"), dev("192.168.0.12", "00:aa:00:00:00:12"))
	r := sameRange("d1", ssid)
	r.DetectOnly = true
	te.isolation(r)
	return te
}

func sameRange(id, ssid string, targets ...proto.IsolationTargetResult) proto.IsolationResult {
	return proto.IsolationResult{TestID: id, Interface: "wlo1", GuestIP: "192.168.0.129", GuestSubnet: "192.168.0.0/24",
		GuestGatewayIP: "192.168.0.1", GuestGatewayMAC: gwMAC, SSID: ssid, Targets: targets}
}

func (te *tenv) sameRangeTest(ssid string, targets ...proto.IsolationTargetResult) *IsolationView {
	te.t.Helper()
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "napster_Guest"); err != nil {
		te.t.Fatal(err)
	}
	te.isolation(sameRange("iso_1", ssid, targets...))
	return te.isoView()
}

func verdicts(v *IsolationView) map[string]string {
	out := map[string]string{}
	if v.Last != nil {
		for _, r := range v.Last.Rows {
			out[r.IP] = r.Verdict
		}
	}
	return out
}

// O defeito: aparelho que ignora ping e não tem porta conhecida aberta, mas
// responde ao ARP com o MAC dele, era contado como bloqueado.
func TestIsolationARPIsALeak(t *testing.T) {
	te := oneRouter(t, "napster_Guest")
	v := te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.1", SeenMAC: gwMAC, Ping: true},
		proto.IsolationTargetResult{IP: "192.168.0.10", SeenMAC: "00:AA:00:00:00:10"},
		proto.IsolationTargetResult{IP: "192.168.0.11", SeenMAC: gwMAC, SeenMACs: []string{gwMAC, "00:aa:00:00:00:11"}},
		// O roteador responde ARP em nome do aparelho (proxy): não prova que ele é alcançável.
		proto.IsolationTargetResult{IP: "192.168.0.12", SeenMAC: gwMAC})
	got := verdicts(v)
	if got["192.168.0.10"] != VerdictReached || got["192.168.0.11"] != VerdictReached || got["192.168.0.12"] != VerdictBlocked {
		t.Fatalf("vereditos: %v", got)
	}
	// O roteador é o mesmo das duas redes: o visitante sempre o alcança e ele não conta.
	if _, ok := got["192.168.0.1"]; ok {
		t.Fatal("roteador compartilhado contado")
	}
	if v.Last.Result != IsolationLeaks || v.Last.Reachable != 2 || v.Last.Tested != 3 || !v.Last.SameSubnet || !v.Last.Rows[0].ARP {
		t.Fatalf("resultado: %+v", v.Last)
	}
}

func TestIsolationOneRouterIsolated(t *testing.T) {
	te := oneRouter(t, "napster_Guest")
	v := te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.10", ViaGateway: true},
		proto.IsolationTargetResult{IP: "192.168.0.11", ViaGateway: true}, proto.IsolationTargetResult{IP: "192.168.0.12", ViaGateway: true})
	if v.Last == nil || v.Last.Result != IsolationIsolated || v.Last.Tested != 3 {
		t.Fatalf("resultado: %+v", v.Last)
	}
}

// Resposta pelo roteador: com um roteador só, é o aparelho da casa; com outro
// roteador na mesma faixa, é alguém da rede de visitantes com o mesmo IP.
func TestIsolationViaGateway(t *testing.T) {
	te := oneRouter(t, "napster_Guest")
	v := te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.10", ViaGateway: true, Ping: true})
	if got := verdicts(v)["192.168.0.10"]; got != VerdictReached {
		t.Fatalf("um roteador: %s", got)
	}
	te = oneRouter(t, "napster_Guest")
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "napster_Guest"); err != nil {
		t.Fatal(err)
	}
	r := sameRange("iso_1", "napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.10", ViaGateway: true, Ping: true})
	r.GuestGatewayMAC = "02:00:00:00:00:99"
	te.isolation(r)
	if got := verdicts(te.isoView())["192.168.0.10"]; got != VerdictOther {
		t.Fatalf("outro roteador: %s", got)
	}
}

// A conferência pelo cabo na hora do teste vale mais que a última varredura.
func TestIsolationUsesOnlineCheck(t *testing.T) {
	te := oneRouter(t, "napster_Guest")
	off, on := false, true
	v := te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.10", Online: &off},
		proto.IsolationTargetResult{IP: "192.168.0.11", Online: &on}, proto.IsolationTargetResult{IP: "192.168.0.12", Online: &off})
	if got := verdicts(v); got["192.168.0.10"] != VerdictOffline || got["192.168.0.11"] != VerdictBlocked || v.Last.Tested != 1 {
		t.Fatalf("no ar: %v %+v", got, v.Last)
	}
	te = oneRouter(t, "napster_Guest")
	v = te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: "192.168.0.10", Online: &off},
		proto.IsolationTargetResult{IP: "192.168.0.11", Online: &off}, proto.IsolationTargetResult{IP: "192.168.0.12", Online: &off})
	if v.Last.Result != IsolationInconclusive {
		t.Fatalf("ninguém no ar: %s", v.Last.Result)
	}
}

// Segunda placa de um aparelho juntado: vale qualquer MAC conhecido dele.
func TestIsolationARPOfSecondCard(t *testing.T) {
	te, id := twoCards(t)
	te.isolation(func() proto.IsolationResult { r := sameRange("d1", "napster_Guest"); r.DetectOnly = true; return r }())
	v := te.sameRangeTest("napster_Guest", proto.IsolationTargetResult{IP: wlanIP, SeenMAC: wlanMAC})
	if got := verdicts(v)[wlanIP]; got != VerdictReached {
		t.Fatalf("2ª placa de %s: %s", id, got)
	}
}

// Faixa e roteador iguais não separam "Wi-Fi de visitantes" de "conectado na
// principal por engano": o nome digitado precisa bater com o do Wi-Fi da placa.
func TestIsolationWrongWiFi(t *testing.T) {
	te := oneRouter(t, "napster")
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "napster_Guest"); !errors.Is(err, ErrWrongWiFi) {
		t.Fatalf("Wi-Fi errado: %v", err)
	}
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", ""); !errors.Is(err, ErrGuestNameNeeded) {
		t.Fatalf("sem nome: %v", err)
	}
	// A placa trocou de Wi-Fi entre a verificação e o teste: nada é gravado como vazamento.
	te = oneRouter(t, "napster_Guest")
	v := te.sameRangeTest("napster", proto.IsolationTargetResult{IP: "192.168.0.10", SeenMAC: "00:aa:00:00:00:10"})
	if v.Last != nil || v.Running || v.Detect.SSID != "napster" {
		t.Fatalf("gravado no Wi-Fi errado: %+v %+v", v.Last, v.Detect)
	}
	if n := te.count(`SELECT COUNT(*) FROM findings WHERE rule_key = ?`, RuleGuestLeak); n != 0 {
		t.Fatal("achado aberto no Wi-Fi errado")
	}
	// Em outra faixa o nome é só registro.
	te = oneRouter(t, "x")
	te.isolation(proto.IsolationResult{TestID: "d2", DetectOnly: true, Interface: "wlo1", GuestSubnet: "192.168.20.0/24", SSID: "Outro"})
	if _, err := te.e.PrepareIsolation(ctx, DefaultNetwork, agentID, "iso_1", "Visitas"); err != nil {
		t.Fatal(err)
	}
}
