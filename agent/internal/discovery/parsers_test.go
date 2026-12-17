package discovery

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseARPDoPcap(t *testing.T) {
	var got []string
	for _, p := range readPcap(t, "arp_replies.pcap") {
		if p.ARP == nil {
			continue
		}
		a, err := parseARP(p.ARP)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, a.SenderIP.String()+"="+FormatMAC(a.SenderMAC))
	}
	want := []string{"192.168.1.1=f0:9f:c2:11:22:33", "192.168.1.20=3a:1f:9e:44:55:66", "192.168.1.30=f4:f5:d8:aa:bb:cc",
		"192.168.1.40=b8:27:eb:12:34:56", "192.168.1.50=00:1b:a9:0a:0b:0c", "192.168.1.51=00:1b:a9:0a:0b:0d",
		"10.9.9.9=00:11:22:33:44:55"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if _, err := parseARP([]byte{0, 1}); err == nil {
		t.Fatal("ARP curto deveria falhar")
	}
}

func TestMarshalARPRequestIdaEVolta(t *testing.T) {
	src := net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x01, 0x0a}
	b := marshalARPRequest(src, ip("192.168.1.10"), ip("192.168.1.77"))
	a, err := parseARP(b)
	if err != nil || a.Op != arpOpRequest || a.SenderIP != ip("192.168.1.10") || a.TargetIP != ip("192.168.1.77") ||
		FormatMAC(a.SenderMAC) != "02:42:c0:a8:01:0a" || !isZero(a.TargetMAC) {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestParseProcNetARP(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "proc_net_arp.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	es, err := parseProcNetARP(f)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Device+":"+e.IP.String()+"="+FormatMAC(e.MAC))
	}
	// 192.168.1.61 é "incomplete" (flags 0x0) e fica de fora.
	want := []string{"eth0:192.168.1.1=f0:9f:c2:11:22:33", "eth0:192.168.1.60=aa:bb:cc:dd:ee:01",
		"eth0:192.168.1.62=00:1b:a9:0a:0b:99", "eth1:10.20.0.5=00:11:22:33:44:66", "docker0:172.17.0.2=02:42:ac:11:00:02"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestParseProcNetRoute(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "proc_net_route.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rs, err := parseProcNetRoute(f)
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{{Device: "eth0", Gateway: ip("192.168.1.1"), Metric: 100}, {Device: "eth1", Gateway: ip("10.20.0.1"), Metric: 200}}
	if !reflect.DeepEqual(rs, want) {
		t.Fatalf("got %+v", rs)
	}
}

func TestMDNSDoPcap(t *testing.T) {
	c := newMDNSCollector()
	for _, p := range udpFrom(t, "mdns_responses.pcap") {
		c.Add(p.Src, p.Payload)
	}
	// Os dois tipos enumerados no pcap (_companion-link, _adisk) já estão na lista
	// do original: não pedem 2ª rodada. Um tipo fora dela pede.
	if got := c.NewServiceTypes(); len(got) != 0 {
		t.Fatalf("NewServiceTypes = %v", got)
	}
	c.svcTypes["_nvstream._tcp.local"] = true
	if got := c.NewServiceTypes(); !reflect.DeepEqual(got, []string{"_nvstream._tcp.local"}) {
		t.Fatalf("NewServiceTypes = %v", got)
	}
	delete(c.svcTypes, "_nvstream._tcp.local")
	res := c.Result()
	cc := res[ip("192.168.1.30")]
	if cc == nil || cc.Hostname != "8a1b2c3d.local" || !reflect.DeepEqual(cc.Services, []string{"_googlecast._tcp"}) ||
		!reflect.DeepEqual(cc.Instances, []string{"Chromecast-8a1b"}) ||
		cc.TXT["md"] != "Chromecast" || cc.TXT["fn"] != "Sala de Estar" || cc.TXT["id"] != "" {
		t.Fatalf("chromecast: %+v", cc)
	}
	mb := res[ip("192.168.1.20")]
	if mb == nil || mb.Hostname != "macbook-ana.local" || !reflect.DeepEqual(mb.Services, []string{"_adisk._tcp"}) ||
		!reflect.DeepEqual(mb.Instances, []string{"MacBook da Ana"}) {
		t.Fatalf("macbook: %+v", mb)
	}
	if _, ok := res[ip("192.168.1.50")]; ok {
		t.Fatal("pacote truncado/consulta não deveria gerar aparelho")
	}
}

func TestMDNSQueriesSaoDNSValido(t *testing.T) {
	qs := append(mdnsBrowseQueries(), mdnsReverseQueries([]netip.Addr{ip("192.168.1.20"), ip("192.168.1.30")})...)
	var names []string
	for _, q := range qs {
		m, err := parseDNS(q)
		if err != nil || m.Response {
			t.Fatalf("consulta inválida: %v", err)
		}
		if len(m.Questions) > mdnsQuestionsPerPacket {
			t.Fatalf("%d perguntas num pacote", len(m.Questions))
		}
		for _, qq := range m.Questions {
			if qq.Type != dnsTypePTR || qq.Class != dnsClassIN|dnsUnicastQ {
				t.Fatalf("pergunta %+v", qq)
			}
			names = append(names, qq.Name)
		}
	}
	all := strings.Join(names, " ")
	for _, want := range []string{mdnsServicesEnum, "_googlecast._tcp.local", "20.1.168.192.in-addr.arpa", "30.1.168.192.in-addr.arpa"} {
		if !strings.Contains(all, want) {
			t.Errorf("falta pergunta %s", want)
		}
	}
}

func TestDNSPonteiroEmLaco(t *testing.T) {
	// Resposta com 1 registro cujo nome aponta para si mesmo.
	b := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12}
	if _, err := parseDNS(b); err == nil {
		t.Fatal("laço de ponteiros deveria falhar")
	}
}

func TestSSDPDoPcap(t *testing.T) {
	c := newSSDPCollector()
	for _, p := range udpFrom(t, "ssdp_responses.pcap") {
		c.Add(p.Src, p.Payload)
	}
	res := c.Result()
	gw := res[ip("192.168.1.1")]
	if gw == nil || gw.UUID != "3c7e2f10-1dd2-11b2-a5c4-f09fc2112233" || gw.Location != "http://192.168.1.1:5000/rootDesc.xml" ||
		!reflect.DeepEqual(gw.Types, []string{"upnp:rootdevice", "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}) ||
		!strings.Contains(gw.Server, "MiniUPnPd") {
		t.Fatalf("gateway: %+v", gw)
	}
	if cc := res[ip("192.168.1.30")]; cc == nil || cc.UUID != "8a1b2c3d-0000-1111-2222-333344445555" {
		t.Fatalf("chromecast: %+v", cc)
	}
	if _, ok := res[ip("192.168.1.50")]; ok {
		t.Fatal("resposta sem USN deveria ser ignorada")
	}
	if !strings.HasPrefix(string(ssdpSearch("ssdp:all")), "M-SEARCH * HTTP/1.1\r\n") {
		t.Fatal("M-SEARCH mal formado")
	}
}

func TestNetBIOSDoPcap(t *testing.T) {
	c := newNetBIOSCollector()
	for _, p := range udpFrom(t, "netbios_nbstat.pcap") {
		c.Add(p.Src, p.Payload)
	}
	res := c.Result()
	if len(res) != 1 {
		t.Fatalf("esperado 1 aparelho, veio %d", len(res))
	}
	nb := res[ip("192.168.1.40")]
	if nb == nil || nb.Name != "RPI-ESCRITORIO" || nb.Workgroup != "WORKGROUP" || nb.MAC != "b8:27:eb:12:34:56" {
		t.Fatalf("%+v", nb)
	}
}

func TestNetBIOSQuery(t *testing.T) {
	q := netbiosQuery(7)
	// 12 cabeçalho + 1 + 32 + 1 + 4
	if len(q) != 50 || q[12] != 0x20 || string(q[13:15]) != "CK" || string(q[15:45]) != strings.Repeat("AA", 15) {
		t.Fatalf("NBSTAT mal formado: %q", q)
	}
	if got := string(encodeNetBIOSName("WORKGROUP", 0)); got != "FHEPFCELEHFCEPFFFACACACACACACAAA" {
		t.Fatalf("encode = %s", got)
	}
}

func TestWSDDoPcap(t *testing.T) {
	c := newWSDCollector()
	for _, p := range udpFrom(t, "wsd_probematches.pcap") {
		c.Add(p.Src, p.Payload)
	}
	res := c.Result()
	pr := res[ip("192.168.1.50")]
	if pr == nil || pr.UUID != "e3248000-80ce-11db-8000-001ba90a0b0c" ||
		!reflect.DeepEqual(pr.Types, []string{"wsdp:Device", "wprt:PrintDeviceType"}) ||
		!reflect.DeepEqual(pr.XAddrs, []string{"http://192.168.1.50:80/WebServices/Device"}) {
		t.Fatalf("impressora: %+v", pr)
	}
	if pc := res[ip("192.168.1.40")]; pc == nil || pc.UUID != "b5c6d7e8-1234-5678-9abc-b827eb123456" {
		t.Fatalf("pc: %+v", pc)
	}
	if !strings.Contains(string(wsdProbe("x")), "<wsd:Probe/>") {
		t.Fatal("Probe mal formado")
	}
}

func TestMACPrivado(t *testing.T) {
	for s, want := range map[string]bool{"3a:1f:9e:44:55:66": true, "da:a1:19:00:00:01": true,
		"f4:f5:d8:aa:bb:cc": false, "00:1b:a9:0a:0b:0c": false} {
		hw, err := ParseMAC(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := IsLocallyAdministered(hw); got != want {
			t.Errorf("%s: LAA=%v, quer %v", s, got, want)
		}
	}
	if FormatMAC(net.HardwareAddr{0, 0, 0, 0, 0, 0}) != "" {
		t.Fatal("MAC nulo deveria virar vazio")
	}
}

func TestEnumerateHosts(t *testing.T) {
	ps := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/30"), netip.MustParsePrefix("192.168.1.8/31"),
		netip.MustParsePrefix("192.168.1.20/32")}
	got := enumerateHosts(ps, ip("192.168.1.2"))
	want := []netip.Addr{ip("192.168.1.1"), ip("192.168.1.8"), ip("192.168.1.9"), ip("192.168.1.20")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if n := len(enumerateHosts([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, netip.Addr{})); n != 254 {
		t.Fatalf("/24 = %d hosts", n)
	}
}
