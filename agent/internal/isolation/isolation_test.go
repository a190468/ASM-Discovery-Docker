package isolation

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/proto"
)

var (
	guestIfc = discovery.Iface{Name: "wlan1", Index: 3, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1},
		Addr: netip.MustParseAddr("192.168.20.50"), Prefix: netip.MustParsePrefix("192.168.20.0/24")}
	guestGW    = netip.MustParseAddr("192.168.20.1")
	guestGWMAC = net.HardwareAddr{2, 0, 0, 0, 0, 0x20}
)

// fakeNet responde como uma rede de visitantes que vaza: o eco de .10 volta e
// a porta 80 do roteador principal aceita.
type fakeNet struct {
	ifaces  map[string]error
	frames  []Frame
	answers func(f Frame) [][]byte
	arp     map[netip.Addr]net.HardwareAddr
	// extra: outro MAC que também responde pelo IP.
	extra map[netip.Addr]net.HardwareAddr
	// main: interfaces da rede principal; wired: quem responde por elas.
	main  []discovery.Iface
	wired map[netip.Addr]net.HardwareAddr
	// lossy: quantas passadas de ARP se perdem antes da primeira resposta.
	lossy map[netip.Addr]int
}

func (f *fakeNet) Interfaces() ([]discovery.Iface, error) { return f.main, nil }

func (f *fakeNet) SSID(discovery.Iface) string { return "Casa_Visitas" }

func (f *fakeNet) Interface(name string) (discovery.Iface, error) {
	if err, ok := f.ifaces[name]; ok {
		if err != nil {
			return discovery.Iface{}, err
		}
		ifc := guestIfc
		ifc.Name = name
		return ifc, nil
	}
	return discovery.Iface{}, ErrDown
}

func (f *fakeNet) DefaultRoutes() ([]discovery.Route, error) {
	return []discovery.Route{{Device: "eth0", Gateway: netip.MustParseAddr("192.168.1.1")}, {Device: "wlan1", Gateway: guestGW, Metric: 600}}, nil
}

func (f *fakeNet) ARPSweep(_ context.Context, ifc discovery.Iface, targets []netip.Addr, _, _ time.Duration) ([]discovery.ARPEntry, error) {
	var out []discovery.ARPEntry
	for _, t := range targets {
		if f.lossy[t] > 0 {
			f.lossy[t]--
			continue
		}
		if ifc.Name == "eth0" {
			if m, ok := f.wired[t]; ok {
				out = append(out, discovery.ARPEntry{IP: t, MAC: m})
			}
			continue
		}
		if m, ok := f.extra[t]; ok {
			out = append(out, discovery.ARPEntry{IP: t, MAC: m})
		}
		if t == guestGW {
			out = append(out, discovery.ARPEntry{IP: t, MAC: guestGWMAC})
		} else if m, ok := f.arp[t]; ok {
			out = append(out, discovery.ARPEntry{IP: t, MAC: m})
		}
	}
	return out, nil
}

func (f *fakeNet) Exchange(_ context.Context, _ discovery.Iface, frames []Frame, _, _ time.Duration) ([][]byte, error) {
	f.frames = frames
	var out [][]byte
	for _, fr := range frames {
		if f.answers != nil {
			out = append(out, f.answers(fr)...)
		}
	}
	return out, nil
}

// answer monta a resposta de um alvo que aceita tudo: eco e SYN-ACK.
func answer(fr Frame, only map[string]bool) [][]byte {
	p := fr.Packet
	src := netip.AddrFrom4([4]byte(p[16:20]))
	dst := netip.AddrFrom4([4]byte(p[12:16]))
	if !only[src.String()] {
		return nil
	}
	switch p[9] {
	case protoICMP:
		b := echoRequest(src, dst, binary.BigEndian.Uint16(p[24:]), 0)
		b[ipHeaderLen] = 0 // echo reply
		return [][]byte{b}
	case protoTCP:
		sport, dport := binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
		b := synPacket(src, dst, dport, sport, 1)
		b[ipHeaderLen+13] = 0x12 // SYN-ACK
		return [][]byte{b}
	}
	return nil
}

func TestRunLeaks(t *testing.T) {
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}, answers: func(f Frame) [][]byte {
		return answer(f, map[string]bool{"192.168.1.10": true, "192.168.1.1": true})
	}}
	tr := &Tester{Net: fn}
	res := tr.Run(t.Context(), Request{Interfaces: []string{"wlan0", "wlan1"}, PortAllowed: func(p int) bool { return p != 22 },
		Test: proto.IsolationTest{TestID: "iso_1", Targets: []proto.IsolationTarget{
			{IP: "192.168.1.1", Ports: []int{80, 443}},
			{IP: "192.168.1.10", Ports: []int{22, 9100}},
			{IP: "192.168.1.30", Ports: []int{554}},
		}}})
	if res.Error != "" || res.Interface != "wlan1" || res.GuestSubnet != "192.168.20.0/24" || res.GuestGatewayMAC != guestGWMAC.String() {
		t.Fatalf("resultado: %+v", res)
	}
	for _, f := range fn.frames {
		if !slices.Equal(f.DstMAC, guestGWMAC) {
			t.Fatalf("frame fora do gateway de visitantes: %v", f.DstMAC)
		}
		if p := f.Packet; netip.AddrFrom4([4]byte(p[12:16])) != guestIfc.Addr {
			t.Fatalf("origem errada")
		}
	}
	if len(fn.frames) != 3+4 { // 3 ecos + 80, 443, 9100 e 554 (22 fora de allowed_ports)
		t.Fatalf("frames: %d", len(fn.frames))
	}
	got := map[string]proto.IsolationTargetResult{}
	for _, r := range res.Targets {
		got[r.IP] = r
	}
	if r := got["192.168.1.1"]; !r.Ping || !slices.Equal(r.Open, []int{80, 443}) {
		t.Fatalf("roteador: %+v", r)
	}
	if r := got["192.168.1.10"]; !r.Ping || !slices.Equal(r.Open, []int{9100}) || !slices.Equal(r.Skipped, []int{22}) {
		t.Fatalf(".10: %+v", r)
	}
	if r := got["192.168.1.30"]; r.Ping || len(r.Open) > 0 {
		t.Fatalf(".30: %+v", r)
	}
}

func TestRunSameSubnetUsesARP(t *testing.T) {
	other := net.HardwareAddr{2, 0, 0, 0, 0, 0x77}
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}, arp: map[netip.Addr]net.HardwareAddr{netip.MustParseAddr("192.168.20.10"): other},
		answers: func(f Frame) [][]byte { return answer(f, map[string]bool{"192.168.20.10": true}) }}
	res := (&Tester{Net: fn}).Run(t.Context(), Request{Interfaces: []string{"wlan1"},
		Test: proto.IsolationTest{TestID: "iso_2", Targets: []proto.IsolationTarget{{IP: "192.168.20.10"}, {IP: "192.168.20.11", Ports: []int{80}}}}})
	if res.Targets[0].SeenMAC != other.String() || !res.Targets[0].Ping {
		t.Fatalf("mesma faixa: %+v", res.Targets[0])
	}
	// .10 vai direto; .11 não respondeu ao ARP e vai pelo roteador (eco e porta 80).
	if len(fn.frames) != 3 || !slices.Equal(fn.frames[0].DstMAC, other) || !slices.Equal(fn.frames[1].DstMAC, guestGWMAC) ||
		!slices.Equal(fn.frames[2].DstMAC, guestGWMAC) {
		t.Fatalf("próximo salto: %+v", fn.frames)
	}
	if res.Targets[0].ViaGateway || !res.Targets[1].ViaGateway || res.Targets[1].SeenMAC != "" {
		t.Fatalf("caminho: %+v", res.Targets)
	}
}

func sameRange(ips ...string) Request {
	r := Request{Interfaces: []string{"wlan1"}, Test: proto.IsolationTest{TestID: "iso"}}
	for _, ip := range ips {
		r.Test.Targets = append(r.Test.Targets, proto.IsolationTarget{IP: ip})
	}
	return r
}

// Wi-Fi perde broadcast: uma passada só de ARP daria "não alcança" falso.
func TestRunRepeatsARP(t *testing.T) {
	ip, mac := netip.MustParseAddr("192.168.20.10"), net.HardwareAddr{2, 0, 0, 0, 0, 0x10}
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}, arp: map[netip.Addr]net.HardwareAddr{ip: mac}, lossy: map[netip.Addr]int{ip: 1, guestGW: 1}}
	res := (&Tester{Net: fn}).Run(t.Context(), sameRange("192.168.20.10"))
	if res.Targets[0].SeenMAC != mac.String() || res.GuestGatewayMAC != guestGWMAC.String() {
		t.Fatalf("resposta na 2ª passada perdida: %+v", res)
	}
}

func TestRunKeepsEveryMAC(t *testing.T) {
	ip := netip.MustParseAddr("192.168.20.10")
	a, b := net.HardwareAddr{2, 0, 0, 0, 0, 0xa}, net.HardwareAddr{2, 0, 0, 0, 0, 0xb}
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}, arp: map[netip.Addr]net.HardwareAddr{ip: a}, extra: map[netip.Addr]net.HardwareAddr{ip: b}}
	res := (&Tester{Net: fn}).Run(t.Context(), sameRange("192.168.20.10"))
	if got := res.Targets[0].SeenMACs; !slices.Equal(got, []string{b.String(), a.String()}) {
		t.Fatalf("MACs: %v", got)
	}
}

// Quem está no ar é conferido na hora, pela interface da rede principal.
func TestRunChecksOnlineByMainInterface(t *testing.T) {
	on, off := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11")
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}, wired: map[netip.Addr]net.HardwareAddr{on: {2, 0, 0, 0, 0, 0x10}},
		main: []discovery.Iface{{Name: "eth0", Addr: netip.MustParseAddr("192.168.1.2"), Prefix: netip.MustParsePrefix("192.168.1.0/24")},
			// A própria interface de visitantes não serve de controle.
			{Name: "wlan1", Addr: guestIfc.Addr, Prefix: netip.MustParsePrefix("10.9.0.0/24")}}}
	res := (&Tester{Net: fn}).Run(t.Context(), sameRange(on.String(), off.String(), "10.9.0.5"))
	if o := res.Targets[0].Online; o == nil || !*o {
		t.Fatalf("no ar: %v", o)
	}
	if o := res.Targets[1].Online; o == nil || *o {
		t.Fatalf("fora do ar: %v", o)
	}
	if res.Targets[2].Online != nil {
		t.Fatal("sem interface principal na faixa, não há como verificar")
	}
	if res.SSID != "Casa_Visitas" {
		t.Fatalf("SSID: %q", res.SSID)
	}
}

func TestRunErrorsAndDetect(t *testing.T) {
	// Sem guest_interfaces na política local: nada sai, a tela explica como configurar.
	if res := (&Tester{Net: &fakeNet{}}).Run(t.Context(), Request{Test: proto.IsolationTest{TestID: "x",
		Targets: []proto.IsolationTarget{{IP: "192.168.1.1"}}}}); res.Error != proto.IsolationNoInterface {
		t.Fatalf("sem política: %+v", res)
	}
	res := (&Tester{Net: &fakeNet{}}).Run(t.Context(), Request{Interfaces: []string{"wlan1"}, Test: proto.IsolationTest{TestID: "x", DetectOnly: true}})
	if res.Error != proto.IsolationNoInterface {
		t.Fatalf("sem interface: %+v", res)
	}
	res = (&Tester{Net: &fakeNet{ifaces: map[string]error{"wlan1": ErrNoAddress}}}).Run(t.Context(),
		Request{Interfaces: []string{"wlan1"}, Test: proto.IsolationTest{TestID: "x", DetectOnly: true}})
	if res.Error != proto.IsolationNoAddress || res.Interface != "wlan1" {
		t.Fatalf("sem IP: %+v", res)
	}
	fn := &fakeNet{ifaces: map[string]error{"wlan1": nil}}
	res = (&Tester{Net: fn}).Run(t.Context(), Request{Interfaces: []string{"wlan1"}, Test: proto.IsolationTest{TestID: "x", DetectOnly: true}})
	if res.Error != "" || res.GuestGatewayIP != guestGW.String() || fn.frames != nil {
		t.Fatalf("detectar: %+v", res)
	}
}

func TestPacketsChecksum(t *testing.T) {
	src, dst := netip.MustParseAddr("192.168.20.50"), netip.MustParseAddr("192.168.1.10")
	for _, p := range [][]byte{echoRequest(src, dst, 7, 1), synPacket(src, dst, 40001, 80, 99)} {
		if checksum(p[:ipHeaderLen]) != 0 {
			t.Fatal("checksum IP")
		}
	}
	e := echoRequest(src, dst, 7, 1)
	if checksum(e[ipHeaderLen:]) != 0 {
		t.Fatal("checksum ICMP")
	}
	// Resposta para outro destino ou com outro ident não conta.
	r := echoRequest(dst, src, 7, 1)
	r[ipHeaderLen] = 0
	if _, ok := parseReply(r, src, 8); ok {
		t.Fatal("ident diferente")
	}
	if _, ok := parseReply(r, dst, 7); ok {
		t.Fatal("destino diferente")
	}
	if rp, ok := parseReply(r, src, 7); !ok || !rp.echo || rp.src != dst {
		t.Fatalf("eco: %+v", rp)
	}
}
