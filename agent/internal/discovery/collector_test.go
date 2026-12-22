package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/proto/oui"
)

// fakeNet reproduz a LAN do cenário dos pcaps (ver testdata/gen_pcaps.py):
// respostas ARP e UDP saem dos pcaps, tabela ARP e rotas dos fixtures de /proc.
type fakeNet struct {
	t       *testing.T
	ifaces  []Iface
	arpErr  error
	mu      sync.Mutex
	swept   [][]netip.Addr
	sent    map[uint16][]Datagram // por porta de destino
	direct  []Datagram            // mDNS direto (unicast para 5353)
	fetched []string              // URLs de descrição UPnP buscadas
	exTTL   map[uint16]int
	arpPkts []ARPEntry
	// failSend: porta de destino cujo 1º envio falha (erro de socket).
	failSend uint16
}

func newFakeNet(t *testing.T) *fakeNet {
	f := &fakeNet{t: t, sent: map[uint16][]Datagram{}, exTTL: map[uint16]int{}}
	f.ifaces = []Iface{
		{Name: "eth0", Index: 2, MAC: net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x01, 0x0a}, Addr: ip("192.168.1.10"),
			Prefix: netip.MustParsePrefix("192.168.1.0/24")},
		{Name: "eth1", Index: 3, MAC: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01}, Addr: ip("10.20.0.2"),
			Prefix: netip.MustParsePrefix("10.20.0.0/24")},
	}
	for _, p := range readPcap(t, "arp_replies.pcap") {
		if p.ARP != nil {
			a, err := parseARP(p.ARP)
			if err != nil {
				t.Fatal(err)
			}
			f.arpPkts = append(f.arpPkts, ARPEntry{IP: a.SenderIP, MAC: a.SenderMAC, Device: "eth0"})
		}
	}
	return f
}

func (f *fakeNet) Interfaces() ([]Iface, error) { return f.ifaces, nil }

func (f *fakeNet) ARPTable() ([]ARPEntry, error) {
	r, err := os.Open(filepath.Join("testdata", "proc_net_arp.txt"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return parseProcNetARP(r)
}

func (f *fakeNet) DefaultRoutes() ([]Route, error) {
	r, err := os.Open(filepath.Join("testdata", "proc_net_route.txt"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return parseProcNetRoute(r)
}

// ARPSweep devolve, como um socket raw faria, todo ARP visto no fio na interface
// (inclusive de fora dos alvos): o filtro é responsabilidade do Collector.
func (f *fakeNet) ARPSweep(_ context.Context, ifc Iface, targets []netip.Addr, _, _ time.Duration) ([]ARPEntry, error) {
	f.mu.Lock()
	f.swept = append(f.swept, slices.Clone(targets))
	f.mu.Unlock()
	if f.arpErr != nil {
		return nil, f.arpErr
	}
	if ifc.Name != "eth0" {
		return nil, nil
	}
	return f.arpPkts, nil
}

func (f *fakeNet) UDPExchange(_ context.Context, ifc Iface, ex Exchange) ([]Packet, error) {
	if len(ex.Out) == 0 {
		f.t.Fatal("troca UDP sem envio")
	}
	port := ex.Out[0].Dst.Port()
	if f.failSend == port && ex.OnSendError != nil {
		ex.OnSendError(0, errors.New("sendto: no route to host"))
	}
	if port == 5353 && ex.Out[0].Dst != mdnsGroup {
		// mDNS direto (unicast): o cenário dos pcaps não tem respostas para ele.
		f.mu.Lock()
		f.direct = append(f.direct, ex.Out...)
		f.mu.Unlock()
		return nil, nil
	}
	f.mu.Lock()
	f.sent[port] = append(f.sent[port], ex.Out...)
	f.exTTL[port] = ex.TTL
	f.mu.Unlock()
	if ifc.Name != "eth0" {
		return nil, nil
	}
	switch port {
	case 5353:
		return udpFrom(f.t, "mdns_responses.pcap"), nil
	case 1900:
		return udpFrom(f.t, "ssdp_responses.pcap"), nil
	case 3702:
		return udpFrom(f.t, "wsd_probematches.pcap"), nil
	case nbPort:
		// Só responde quem recebeu a consulta unicast, 2,5 ms depois do envio.
		base := time.Unix(1797508800, 0)
		for i := range ex.Out {
			if ex.OnSent != nil {
				ex.OnSent(i, base)
			}
		}
		var out []Packet
		for _, p := range udpFrom(f.t, "netbios_nbstat.pcap") {
			if slices.ContainsFunc(ex.Out, func(d Datagram) bool { return d.Dst.Addr() == p.Src }) {
				p.At = base.Add(2500 * time.Microsecond)
				out = append(out, p)
			}
		}
		return out, nil
	}
	return nil, nil
}

var fastTiming = Timing{ARPPasses: 2, MaxScan: 10 * time.Second}

func newTestCollector(t *testing.T, n Net) *Collector {
	db, err := oui.Default()
	if err != nil {
		t.Fatal(err)
	}
	var fetch HTTPGetFunc = func(context.Context, string) ([]byte, error) { return nil, errors.New("sem HTTP no teste") }
	if fn, ok := n.(*fakeNet); ok {
		fetch = fn.httpGet
	}
	return New(Options{Net: n, OUI: db, Timing: fastTiming, Now: func() time.Time { return time.UnixMilli(1797508800000) },
		HTTPGet: fetch})
}

// httpGet serve o XML de descrição do roteador do cenário (LOCATION do pcap).
func (f *fakeNet) httpGet(_ context.Context, u string) ([]byte, error) {
	f.mu.Lock()
	f.fetched = append(f.fetched, u)
	f.mu.Unlock()
	if u != "http://192.168.1.1:5000/rootDesc.xml" {
		return nil, errors.New("404")
	}
	return []byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Roteador
  Sala</friendlyName><manufacturer>Ubiquiti</manufacturer><modelName>UniFi Dream Machine</modelName>
<modelNumber>UDM</modelNumber>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><friendlyName>WAN</friendlyName></device></deviceList>
</device></root>`), nil
}

func TestCollectorScanPontaAPonta(t *testing.T) {
	fn := newFakeNet(t)
	res, err := newTestCollector(t, fn).Scan(context.Background(), "scan_1", []string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ScanID != "scan_1" || len(res.Scopes) != 1 || len(res.Warnings) != 0 {
		t.Fatalf("resultado: %+v", res)
	}
	s := res.Scopes[0]
	if s.Interface != "eth0" || s.Subnet != "192.168.1.0/24" || s.AgentIP != "192.168.1.10" ||
		s.GatewayIP != "192.168.1.1" || s.GatewayMAC != "f0:9f:c2:11:22:33" || !s.Swept {
		t.Fatalf("escopo: %+v", s)
	}

	byIP := map[string]proto.ScanDevice{}
	var ips []string
	for _, d := range s.Devices {
		byIP[d.IP] = d
		ips = append(ips, d.IP)
	}
	want := []string{"192.168.1.1", "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40", "192.168.1.50",
		"192.168.1.51", "192.168.1.60", "192.168.1.62"}
	if !slices.Equal(ips, want) {
		t.Fatalf("aparelhos (ordenados por IP):\n got %v\nwant %v", ips, want)
	}

	gw := byIP["192.168.1.1"]
	// XML de descrição UPnP lido no próprio aparelho, só do dispositivo raiz.
	if gw.SSDP == nil || gw.SSDP.FriendlyName != "Roteador Sala" || gw.SSDP.Manufacturer != "Ubiquiti" ||
		gw.SSDP.ModelName != "UniFi Dream Machine" || gw.SSDP.ModelNumber != "UDM" ||
		gw.SSDP.DeviceType != "urn:schemas-upnp-org:device:InternetGatewayDevice:1" {
		t.Errorf("descrição UPnP do gateway: %+v", gw.SSDP)
	}
	if !gw.IsGateway || !strings.Contains(gw.Vendor, "Ubiquiti") || gw.SSDP == nil ||
		!slices.Equal(gw.Sources, []string{proto.SourceARPSweep, proto.SourceARPTable, proto.SourceSSDP}) {
		t.Errorf("gateway: %+v", gw)
	}
	if self := byIP["192.168.1.10"]; !slices.Equal(self.Sources, []string{proto.SourceSelf}) || !self.PrivateMAC {
		t.Errorf("host do agente: %+v", self)
	}
	mb := byIP["192.168.1.20"]
	if !mb.PrivateMAC || mb.Vendor != "" || mb.MDNS == nil || mb.MDNS.Hostname != "macbook-ana.local" {
		t.Errorf("MAC privado: %+v", mb)
	}
	cc := byIP["192.168.1.30"]
	if cc.PrivateMAC || !strings.Contains(cc.Vendor, "Google") || cc.MDNS == nil || cc.MDNS.TXT["md"] != "Chromecast" ||
		cc.SSDP == nil || cc.SSDP.UUID == "" {
		t.Errorf("chromecast: %+v", cc)
	}
	pc := byIP["192.168.1.40"]
	// Tempo de resposta: do NBSTAT unicast à 1ª resposta (2,5 ms no fake).
	if pc.RTTMs != 2.5 || byIP["192.168.1.10"].RTTMs != 0 {
		t.Errorf("tempo de resposta: pc=%v agente=%v", pc.RTTMs, byIP["192.168.1.10"].RTTMs)
	}
	pc = byIP["192.168.1.40"]
	if pc.NetBIOS == nil || pc.NetBIOS.Name != "RPI-ESCRITORIO" || pc.WSD == nil ||
		!strings.Contains(pc.Vendor, "Raspberry Pi") {
		t.Errorf("pc: %+v", pc)
	}
	if pr := byIP["192.168.1.50"]; pr.WSD == nil || !strings.Contains(pr.Vendor, "Brother") || pr.NetBIOS != nil {
		t.Errorf("impressora: %+v", pr)
	}
	// Só da tabela ARP do kernel (passivo).
	if d := byIP["192.168.1.60"]; !slices.Equal(d.Sources, []string{proto.SourceARPTable}) || !d.PrivateMAC {
		t.Errorf("entrada passiva: %+v", d)
	}
	if _, ok := byIP["10.9.9.9"]; ok {
		t.Error("aparelho fora do alvo entrou no resultado")
	}

	// ARP: 1ª passada com os 253 hosts (sem o próprio IP), 2ª só com quem não respondeu.
	if len(fn.swept) != 2 || len(fn.swept[0]) != 253 || slices.Contains(fn.swept[0], ip("192.168.1.10")) {
		t.Fatalf("passadas ARP: %d, 1ª com %d alvos", len(fn.swept), len(fn.swept[0]))
	}
	if slices.Contains(fn.swept[1], ip("192.168.1.30")) || len(fn.swept[1]) != 253-6 {
		t.Fatalf("2ª passada repetiu quem respondeu: %d alvos", len(fn.swept[1]))
	}
	// NetBIOS só em unicast para IPs vivos do alvo.
	for _, d := range fn.sent[nbPort] {
		if _, ok := byIP[d.Dst.Addr().String()]; !ok || d.Dst.Addr() == ip("192.168.1.10") {
			t.Errorf("NBSTAT para %s, que não é aparelho vivo", d.Dst)
		}
	}
	// mDNS direto: um PTR reverso unicast para cada aparelho vivo, na porta 5353.
	if len(fn.direct) != len(want)-1 {
		t.Errorf("mDNS direto para %d aparelhos, esperava %d", len(fn.direct), len(want)-1)
	}
	for _, d := range fn.direct {
		m, err := parseDNS(d.Payload)
		if err != nil || len(m.Questions) != 1 || m.Questions[0].Name != reverseName(d.Dst.Addr()) || d.Dst.Port() != 5353 {
			t.Errorf("mDNS direto para %s: %+v %v", d.Dst, m, err)
		}
	}
	// URLs de descrição: só LOCATION no próprio IP (gateway e Chromecast).
	slices.Sort(fn.fetched)
	if !slices.Equal(fn.fetched, []string{"http://192.168.1.1:5000/rootDesc.xml", "http://192.168.1.30:8008/ssdp/device-desc.xml"}) {
		t.Errorf("descrições UPnP buscadas: %v", fn.fetched)
	}
	// mDNS consultou os tipos da lista do original (_adisk entre eles) e saiu com TTL 255.
	var sawAdisk bool
	for _, d := range fn.sent[5353] {
		if d.Dst != mdnsGroup {
			t.Errorf("mDNS para %s", d.Dst)
		}
		m, err := parseDNS(d.Payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range m.Questions {
			sawAdisk = sawAdisk || q.Name == "_adisk._tcp.local"
		}
	}
	if !sawAdisk || fn.exTTL[5353] != 255 {
		t.Errorf("mDNS com _adisk=%v TTL=%d", sawAdisk, fn.exTTL[5353])
	}

	raw, err := json.Marshal(res)
	if err != nil || len(raw) == 0 {
		t.Fatal(err)
	}
}

func TestCollectorSoTocaOsAlvos(t *testing.T) {
	fn := newFakeNet(t)
	res, err := newTestCollector(t, fn).Scan(context.Background(), "s", []string{"192.168.1.16/28", "172.31.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, pass := range fn.swept {
		for _, a := range pass {
			if !netip.MustParsePrefix("192.168.1.16/28").Contains(a) {
				t.Fatalf("ARP para %s, fora do alvo", a)
			}
		}
	}
	if len(res.Scopes) != 1 {
		t.Fatalf("escopos: %d", len(res.Scopes))
	}
	for _, d := range res.Scopes[0].Devices {
		if !netip.MustParsePrefix("192.168.1.16/28").Contains(ip(d.IP)) {
			t.Errorf("aparelho %s fora do alvo no resultado", d.IP)
		}
	}
	// O gateway fica fora do alvo, mas o MAC dele vem da tabela ARP (passiva).
	if s := res.Scopes[0]; s.GatewayMAC != "f0:9f:c2:11:22:33" {
		t.Errorf("gateway: %+v", s)
	}
	if !slices.Contains(res.Warnings, "172.31.0.0/24: nenhuma interface do host está nessa sub-rede") {
		t.Errorf("avisos: %v", res.Warnings)
	}
}

func TestCollectorSemNetRawSegueComFontesPassivas(t *testing.T) {
	fn := newFakeNet(t)
	fn.arpErr = errors.New("socket AF_PACKET negado (falta CAP_NET_RAW?)")
	res, err := newTestCollector(t, fn).Scan(context.Background(), "s", []string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	s := res.Scopes[0]
	if s.Swept || len(fn.swept) != 1 || len(res.Warnings) != 1 {
		t.Fatalf("swept=%v passadas=%d avisos=%v", s.Swept, len(fn.swept), res.Warnings)
	}
	// Tabela ARP, mDNS, SSDP e WSD continuam funcionando.
	if len(s.Devices) < 5 {
		t.Fatalf("só %d aparelhos sem o sweep", len(s.Devices))
	}
}

func TestCollectorDuasInterfaces(t *testing.T) {
	fn := newFakeNet(t)
	res, err := newTestCollector(t, fn).Scan(context.Background(), "s", []string{"192.168.1.0/24", "10.20.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Scopes) != 2 || res.Scopes[1].Interface != "eth1" || res.Scopes[1].GatewayIP != "10.20.0.1" {
		t.Fatalf("escopos: %+v", res.Scopes)
	}
	var ips []string
	for _, d := range res.Scopes[1].Devices {
		ips = append(ips, d.IP)
	}
	if !slices.Equal(ips, []string{"10.20.0.2", "10.20.0.5"}) {
		t.Fatalf("eth1: %v", ips)
	}
}

func TestCollectorStatsParaOLogDaSessao(t *testing.T) {
	fn := newFakeNet(t)
	fn.failSend = nbPort
	c := newTestCollector(t, fn)
	res, err := c.Scan(context.Background(), "s", []string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	st := res.Scopes[0].Stats
	if st == nil || st.PacketsMDNS == 0 || st.PacketsSSDP == 0 || st.PacketsWSD == 0 || st.PacketsNetBIOS == 0 {
		t.Fatalf("pacotes: %+v", st)
	}
	if st.ARPSweep == 0 || st.ARPTable == 0 {
		t.Fatalf("ARP: %+v", st)
	}
	if st.SocketErrors != 1 || st.LastSocketError != "sendto: no route to host" {
		t.Fatalf("erros de socket: %+v", st)
	}
	if res.SessionSeq != 1 {
		t.Fatalf("session_seq = %d", res.SessionSeq)
	}
	res, err = c.Scan(context.Background(), "s2", []string{"192.168.1.0/24"})
	if err != nil || res.SessionSeq != 2 {
		t.Fatalf("2ª varredura: seq %d, %v", res.SessionSeq, err)
	}
}

func TestCollectorIgnoraPontesDoDocker(t *testing.T) {
	fn := newFakeNet(t)
	fn.ifaces = append(fn.ifaces,
		Iface{Name: "docker0", Index: 4, MAC: net.HardwareAddr{0x02, 0x42, 0x11, 0x22, 0x33, 0x44}, Addr: ip("172.17.0.1"),
			Prefix: netip.MustParsePrefix("172.17.0.0/16")},
		Iface{Name: "br-3f2a9c1d7e10", Index: 5, MAC: net.HardwareAddr{0x02, 0x42, 0x55, 0x66, 0x77, 0x88}, Addr: ip("172.18.0.1"),
			Prefix: netip.MustParsePrefix("172.18.0.0/16")})
	res, err := newTestCollector(t, fn).Scan(context.Background(), "s", []string{"192.168.1.0/24", "172.17.0.0/24", "172.18.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Scopes) != 1 || res.Scopes[0].Interface != "eth0" {
		t.Fatalf("escopos: %+v", res.Scopes)
	}
}

func TestCollectorAlvoInvalido(t *testing.T) {
	c := newTestCollector(t, newFakeNet(t))
	for _, cidrs := range [][]string{nil, {"x"}, {"fe80::/64"}} {
		if _, err := c.Scan(context.Background(), "s", cidrs); err == nil {
			t.Errorf("%v deveria falhar", cidrs)
		}
	}
}

// Um IP respondido por duas placas (Linux com cabo e Wi-Fi na mesma rede): o
// segundo MAC vai em AltMACs. A resposta da rodada vale mais que a tabela ARP
// do kernel, que pode estar velha.
func TestScanReportsAlternateMACs(t *testing.T) {
	f := newFakeNet(t)
	eth := net.HardwareAddr{0xe8, 0xff, 0x1e, 0xdd, 0x7d, 0xa1}
	wlan := net.HardwareAddr{0x70, 0x68, 0x71, 0x5e, 0xfb, 0xf4}
	gw := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x99}
	f.arpPkts = []ARPEntry{
		{IP: ip("192.168.1.107"), MAC: eth, Device: "eth0"},
		{IP: ip("192.168.1.107"), MAC: wlan, Device: "eth0"},
		{IP: ip("192.168.1.107"), MAC: eth, Device: "eth0"},
		{IP: ip("192.168.1.1"), MAC: gw, Device: "eth0"},
	}
	res, err := newTestCollector(t, f).Scan(context.Background(), "s", []string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]proto.ScanDevice{}
	for _, d := range res.Scopes[0].Devices {
		got[d.IP] = d
	}
	if d := got["192.168.1.107"]; d.MAC != FormatMAC(eth) || !slices.Equal(d.AltMACs, []string{FormatMAC(wlan)}) {
		t.Errorf("107: %s %v", d.MAC, d.AltMACs)
	}
	if d := got["192.168.1.1"]; d.MAC != FormatMAC(gw) || len(d.AltMACs) != 0 {
		t.Errorf("tabela ARP velha venceu a resposta: %s %v", d.MAC, d.AltMACs)
	}
}
