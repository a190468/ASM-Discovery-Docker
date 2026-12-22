package inventory

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const (
	ethMAC  = "e8:ff:1e:dd:7d:a1"
	wlanMAC = "70:68:71:5e:fb:f4"
	ethIP   = "192.168.0.107"
	wlanIP  = "192.168.0.119"
)

// flux é um IP respondido por mais de uma placa.
func flux(ip, first string, others ...string) proto.ScanDevice {
	d := dev(ip, first)
	d.AltMACs = others
	return d
}

func (te *tenv) merges() []MergeSuggestion {
	te.t.Helper()
	ms, err := te.e.MergeSuggestions(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	return ms
}

func (te *tenv) device(id string) Device {
	te.t.Helper()
	ds, err := te.e.Devices(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	for _, d := range ds {
		if d.ID == id {
			return d
		}
	}
	te.t.Fatalf("aparelho %s não está na lista", id)
	return Device{}
}

// addrs devolve o IP principal e os das outras placas presentes.
func (te *tenv) addrs(id string) []string {
	d := te.device(id)
	out := []string{d.IP + " " + d.MAC}
	for _, c := range d.Cards {
		if c.Present {
			out = append(out, c.IP+" "+c.MAC)
		}
	}
	return out
}

// twoCards prepara uma máquina com cabo e Wi-Fi já juntada e devolve o id dela.
func twoCards(t *testing.T) (*tenv, string) {
	t.Helper()
	te := newTest(t)
	te.scan(flux(ethIP, ethMAC, wlanMAC), flux(wlanIP, wlanMAC, ethMAC))
	ms := te.merges()
	if len(ms) != 1 {
		t.Fatalf("sugestões: %+v", ms)
	}
	if err := te.e.MergeDevices(ctx, DefaultNetwork, MergeInput{From: ms[0].NewID, To: ms[0].OldID, Why: ms[0].Why}); err != nil {
		t.Fatal(err)
	}
	return te, ms[0].OldID
}

func (te *tenv) noise(id string) []string {
	var out []string
	for _, h := range te.history(id) {
		if h != "" && (h[:3] == "cha" || h[:3] == "mac" || h[:3] == "abs" || h[:3] == "ret") {
			out = append(out, h)
		}
	}
	return out
}

func TestSuggestMergeOfTwoCards(t *testing.T) {
	te := newTest(t)
	te.scan(flux(ethIP, ethMAC, wlanMAC), flux(wlanIP, ethMAC, wlanMAC))
	ms := te.merges()
	if len(ms) != 1 || !slices.Equal(ms[0].Why, []string{"cards"}) || ms[0].Confidence != "high" {
		t.Fatalf("sugestões: %+v", ms)
	}
	if err := te.e.RejectMerge(ctx, DefaultNetwork, ms[0].NewID, ms[0].OldID, ""); err != nil {
		t.Fatal(err)
	}
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("recusada, mas voltou: %+v", ms)
	}
}

// Só um dos IPs é respondido pelas duas placas: pode ser um repetidor. Só vira
// sugestão, com confiança média, depois de se repetir, e nunca com quem
// responde por vários.
func TestOneWayOverlapNeedsRepetition(t *testing.T) {
	te := newTest(t)
	round := func() { te.scan(dev(ethIP, ethMAC), flux(wlanIP, wlanMAC, ethMAC)) }
	round()
	round()
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("cedo demais: %+v", ms)
	}
	round()
	if ms := te.merges(); len(ms) != 1 || ms[0].Confidence != "medium" {
		t.Fatalf("sugestões: %+v", ms)
	}
	const other = "00:aa:00:00:00:33"
	te.scan(dev(ethIP, ethMAC), flux(wlanIP, wlanMAC, ethMAC), flux("192.168.0.33", other, ethMAC))
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("repetidor sugerido: %+v", ms)
	}
}

// Um conflito de IP passageiro (outro aparelho recebeu o IP que a máquina acabou
// de largar) não impede a sugestão para sempre. Dados do siem-t5 em 2026-12-22:
// o cabo responde pelos dois IPs dele, o Wi-Fi só pelo próprio.
func TestOldConflictDoesNotBlockSuggestion(t *testing.T) {
	const other = "f8:fc:e1:2d:0b:d1"
	te := newTest(t)
	te.scan(dev(ethIP, ethMAC), flux(wlanIP, other, ethMAC))
	round := func() { te.scan(dev(ethIP, ethMAC), flux("192.168.0.126", ethMAC, wlanMAC), dev(wlanIP, other)) }
	round()
	round()
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("cedo demais: %+v", ms)
	}
	round()
	if ms := te.merges(); len(ms) != 1 {
		t.Fatalf("sugestões: %+v", ms)
	}
	// Quem respondeu pelo outro várias vezes continua contando como repetidor.
	for range overlapMinScans {
		te.scan(dev(ethIP, ethMAC), flux(wlanIP, other, ethMAC))
	}
	for range 4 {
		round()
	}
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("repetidor sugerido: %+v", ms)
	}
}

// Conflito de IP, gateway e MACs iguais não são sinal de máquina única.
func TestNoCardSuggestion(t *testing.T) {
	te := newTest(t)
	gw := dev("192.168.0.1", gwMAC)
	gw.IsGateway = true
	for range 4 {
		te.scan(gw, flux("192.168.0.50", "00:aa:00:00:00:50", "00:aa:00:00:00:51"),
			flux("192.168.0.60", "00:aa:00:00:00:60", gwMAC),
			dev("192.168.0.100", hostMAC), dev("192.168.0.190", hostMAC))
	}
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("sugestões: %+v", ms)
	}
}

// Fica o registro com mais decisões do cliente.
func TestCardMergeKeepsDecidedRecord(t *testing.T) {
	te := newTest(t)
	te.scan(dev(ethIP, ethMAC))
	te.scan(flux(ethIP, ethMAC, wlanMAC), flux(wlanIP, wlanMAC, ethMAC))
	name := "siem-t5"
	if _, err := te.e.SetApproval(ctx, te.idByIP(wlanIP), SetApprovalInput{Status: ApprovalAuthorized, Name: &name}); err != nil {
		t.Fatal(err)
	}
	if ms := te.merges(); len(ms) != 1 || ms[0].OldID != te.idByIP(wlanIP) {
		t.Fatalf("sugestões: %+v", ms)
	}
}

func TestMergedCardsStayQuiet(t *testing.T) {
	te, id := twoCards(t)
	want := []string{ethIP + " " + ethMAC, wlanIP + " " + wlanMAC}
	eq(t, te.addrs(id), want)
	for range 2 {
		te.scan(flux(ethIP, wlanMAC, ethMAC), flux(wlanIP, ethMAC, wlanMAC))
		te.scan(dev(ethIP, ethMAC), dev(wlanIP, ethMAC)) // só o cabo respondeu, pelos dois
		te.scan(dev(ethIP, wlanMAC), dev(wlanIP, wlanMAC))
	}
	eq(t, te.addrs(id), want)
	eq(t, te.noise(id), nil)
	if n := len(te.inventory()); n != 1 {
		t.Fatalf("%d aparelhos: %v", n, te.inventory())
	}
	if ms := te.merges(); len(ms) != 0 {
		t.Fatalf("sugestões: %+v", ms)
	}
}

// Cabo fora: o aparelho continua presente pelo Wi-Fi, sem evento falso.
func TestCardGoesAwayAndReturns(t *testing.T) {
	te, id := twoCards(t)
	te.scan(dev(wlanIP, wlanMAC))
	te.scan(dev(wlanIP, wlanMAC))
	eq(t, te.addrs(id), []string{wlanIP + " " + wlanMAC})
	if st, _ := te.state(id); st != StateOnline {
		t.Fatalf("estado %s", st)
	}
	te.scan(dev(wlanIP, wlanMAC), dev(ethIP, ethMAC))
	eq(t, te.addrs(id), []string{wlanIP + " " + wlanMAC, ethIP + " " + ethMAC})
	eq(t, te.noise(id), nil)
	te.scan()
	te.scan()
	eq(t, te.noise(id), []string{"absent state online→absent"})
}

func TestCardIPChangeIsOneEvent(t *testing.T) {
	te, id := twoCards(t)
	te.scan(dev(ethIP, ethMAC), dev("192.168.0.130", wlanMAC))
	te.scan(dev(ethIP, ethMAC), dev("192.168.0.130", wlanMAC))
	eq(t, te.addrs(id), []string{ethIP + " " + ethMAC, "192.168.0.130 " + wlanMAC})
	eq(t, te.noise(id), []string{"changed ip " + wlanIP + "→192.168.0.130"})
}

// Máquina virtual em bridge numa das placas continua separada.
func TestVMBehindMergedCard(t *testing.T) {
	te, id := twoCards(t)
	for range 2 {
		te.scan(dev(ethIP, ethMAC), dev(wlanIP, wlanMAC), dev("192.168.0.130", wlanMAC))
	}
	eq(t, te.addrs(id), []string{ethIP + " " + ethMAC, wlanIP + " " + wlanMAC})
	if vm := te.idByIP("192.168.0.130"); vm == id || len(te.inventory()) != 2 {
		t.Fatalf("inventário: %v", te.inventory())
	}
	eq(t, te.noise(id), nil)
}

func TestProbeCoversAllCards(t *testing.T) {
	te, id := twoCards(t)
	for _, f := range []func() ([]string, error){
		func() ([]string, error) { return te.e.ProbeTargets(ctx, agentID, time.Hour) },
		func() ([]string, error) { return te.e.ManualProbeTargets(ctx, agentID, "", id) },
	} {
		ips, err := f()
		if err != nil {
			t.Fatal(err)
		}
		eq(t, ips, []string{ethIP, wlanIP})
	}
	open := func() []string {
		var out []string
		for _, p := range te.device(id).Ports {
			out = append(out, p.Proto+"/"+strconv.Itoa(p.Port))
		}
		return out
	}
	tcp := []int{22, 80, 443}
	up := func(ip string, ports ...int) proto.ProbeTarget {
		return proto.ProbeTarget{IP: ip, Responsive: true, TCPOpen: ports}
	}
	te.probe(tcp, nil, up(ethIP, 22, 80), up(wlanIP, 22, 443))
	eq(t, open(), []string{"tcp/22", "tcp/80", "tcp/443"})
	if n := len(portEvents(te.history(id))); n != 3 {
		t.Fatalf("eventos: %q", te.history(id))
	}
	if ips, _ := te.e.ProbeTargets(ctx, agentID, time.Hour); len(ips) != 0 {
		t.Fatalf("sondaria de novo: %v", ips)
	}
	// O Wi-Fi não respondeu: a porta que só ele tinha não é dada como fechada.
	te.probe(tcp, nil, up(ethIP, 22, 80), proto.ProbeTarget{IP: wlanIP})
	eq(t, open(), []string{"tcp/22", "tcp/80", "tcp/443"})
	te.probe(tcp, nil, up(ethIP, 22, 80), up(wlanIP, 22))
	eq(t, open(), []string{"tcp/22", "tcp/80"})
}

// Os dois registros já tinham portas e achados: nada se perde nem conta em dobro.
func TestCardMergeSumsPortsAndFindings(t *testing.T) {
	te := newTest(t)
	te.scan(flux(ethIP, ethMAC, wlanMAC), flux(wlanIP, wlanMAC, ethMAC))
	te.probe([]int{23, 80}, nil, proto.ProbeTarget{IP: ethIP, Responsive: true, TCPOpen: []int{23, 80}},
		proto.ProbeTarget{IP: wlanIP, Responsive: true, TCPOpen: []int{23}})
	telnet := func(ip string, up bool) proto.RiskTaskResult {
		return proto.RiskTaskResult{IP: ip, Check: proto.RiskCheckTelnet, Port: 23, Reached: true, Connected: up, Banner: "login:"}
	}
	te.risk("res_c1", proto.RiskResult{CheckID: "c1", Tasks: []proto.RiskTaskResult{telnet(ethIP, true), telnet(wlanIP, true)}})
	m := te.merges()[0]
	if err := te.e.MergeDevices(ctx, DefaultNetwork, MergeInput{From: m.NewID, To: m.OldID, Why: m.Why}); err != nil {
		t.Fatal(err)
	}
	if n := len(te.device(m.OldID).Ports); n != 2 {
		t.Fatalf("portas: %+v", te.device(m.OldID).Ports)
	}
	if n := te.count(`SELECT COUNT(*) FROM findings WHERE status = 'open'`); n != 1 {
		t.Fatalf("%d achados abertos", n)
	}
	tasks, n, err := te.e.RiskTasks(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tk := range tasks {
		got = append(got, tk.IP+" "+tk.Check)
	}
	eq(t, got, []string{ethIP + " telnet", ethIP + " http_admin", wlanIP + " telnet", wlanIP + " http_admin"})
	if n != 1 {
		t.Fatalf("%d aparelhos", n)
	}
	// Aberto só pelo Wi-Fi: continua aberto. Fechado nos dois: resolvido.
	te.risk("res_c2", proto.RiskResult{CheckID: "c2", Tasks: []proto.RiskTaskResult{telnet(ethIP, false), telnet(wlanIP, true)}})
	if te.count(`SELECT COUNT(*) FROM findings WHERE status = 'open'`) != 1 {
		t.Fatal("resolvido cedo demais")
	}
	te.risk("res_c3", proto.RiskResult{CheckID: "c3", Tasks: []proto.RiskTaskResult{telnet(ethIP, false), telnet(wlanIP, false)}})
	if te.count(`SELECT COUNT(*) FROM findings WHERE status = 'open'`) != 0 {
		t.Fatal("deveria estar resolvido")
	}
}

func TestMergedCardsInDHCPList(t *testing.T) {
	te, _ := twoCards(t)
	c, err := te.e.CompareDHCP(ctx, DefaultNetwork, []DHCPEntry{{MAC: ethMAC, IP: ethIP}, {IP: wlanIP}}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Matched != 2 || c.Never != 0 || c.AppOnly != 0 {
		t.Fatalf("%+v", c)
	}
	for _, r := range c.Rows {
		if r.IP == wlanIP && r.MAC != wlanMAC {
			t.Fatalf("placa trocada: %+v", r)
		}
	}
}

// Trocar o roteador não desfaz a junção.
func TestReplaceRouterKeepsCards(t *testing.T) {
	te, id := twoCards(t)
	oldID := te.routers(DefaultNetwork)[0].ID
	te.scanGW(newGwMAC, flux("192.168.0.7", ethMAC, wlanMAC), flux("192.168.0.8", wlanMAC, ethMAC))
	for _, r := range te.routers(DefaultNetwork) {
		if r.ID != oldID {
			if _, err := te.e.ReplaceRouter(ctx, DefaultNetwork, r.ID, oldID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(te.inventory()) != 1 {
		t.Fatalf("inventário: %q", te.inventory())
	}
	got := te.addrs(id)
	slices.Sort(got)
	eq(t, got, []string{"192.168.0.7 " + ethMAC, "192.168.0.8 " + wlanMAC})
}

func TestMergedCardsTimeline(t *testing.T) {
	te, id := twoCards(t)
	lines, err := te.e.Timeline(ctx, id, te.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if l.Text == "Registros juntados (mesma máquina, mais de uma placa de rede)" {
			return
		}
	}
	t.Fatalf("%+v", lines)
}
