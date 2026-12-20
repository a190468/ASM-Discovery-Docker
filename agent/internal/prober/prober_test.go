package prober

import (
	"bytes"
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Os testes usam IPs fictícios (10.0.0.x) como "aparelhos" e apontam cada um,
// pelo gancho resolve, para servidores TCP/UDP falsos em 127.0.0.1. Assim rodam
// em qualquer SO, sem root e sem depender de 127.0.0.2+.

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// fakeTCP aceita conexões e as fecha (porta aberta).
func fakeTCP(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// closedTCP devolve um endereço onde ninguém escuta (connect recebe RST).
func closedTCP(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddrPort(ln.Addr().String())
	_ = ln.Close()
	return a
}

// fakeUDP responde a um datagrama aceito por want enquanto on estiver ligado. Com
// otherPort, responde de outro socket (como alguns aparelhos SSDP/WS-Discovery).
type fakeUDP struct {
	addr      netip.AddrPort
	on        atomic.Bool
	got       atomic.Int32
	wrongData atomic.Int32
}

func newFakeUDP(t *testing.T, want func([]byte) bool, otherPort bool) *fakeUDP {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reply := pc
	if otherPort {
		if reply, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = pc.Close(); _ = reply.Close() })
	f := &fakeUDP{addr: netip.MustParseAddrPort(pc.LocalAddr().String())}
	f.on.Store(true)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.got.Add(1)
			if !want(buf[:n]) {
				f.wrongData.Add(1)
				continue
			}
			if f.on.Load() {
				_, _ = reply.WriteTo([]byte("resposta"), from)
			}
		}
	}()
	return f
}

// payloadsOf aceita qualquer datagrama que o serviço monta para o aparelho
// (compara o pedido montado com os bytes sorteados zerados).
func payloadsOf(t *testing.T, u UDPService) func([]byte) bool {
	t.Helper()
	want, err := u.Render(PayloadVars{Rand: zeroReader{}})
	if err != nil {
		t.Fatal(err)
	}
	return func(b []byte) bool {
		return slices.ContainsFunc(want, func(w []byte) bool { return bytes.Equal(w, b) })
	}
}

// zeroReader é a "aleatoriedade" dos testes: só zeros.
type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// fixedPayload monta sempre o mesmo datagrama (testes de reenvio).
func fixedPayload(b []byte) buildFunc {
	return func(netip.AddrPort) ([][]byte, error) { return [][]byte{b}, nil }
}

// testCatalog: 3 portas TCP e 2 serviços UDP com payloads do catálogo real.
func testCatalog(t *testing.T) *Catalog {
	t.Helper()
	def, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	snmp, _ := def.udp(161)
	ssdp, _ := def.udp(1900)
	return &Catalog{
		Version: "teste",
		TCP:     []TCPPort{{Port: 22, Service: "ssh"}, {Port: 23, Service: "telnet"}, {Port: 80, Service: "http"}},
		UDP:     []UDPService{snmp, ssdp},
	}
}

// routes mapeia (aparelho, porta, udp) para um servidor falso. O que não está
// mapeado vai para uma porta TCP fechada ou um UDP mudo.
type routes struct {
	mu       sync.Mutex
	m        map[routeKey]netip.AddrPort
	closed   netip.AddrPort
	silent   netip.AddrPort
	order    []routeKey
	byTarget map[netip.AddrPort]netip.Addr
}

type routeKey struct {
	ip   netip.Addr
	port int
	udp  bool
}

func newRoutes(t *testing.T) *routes {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0") // recebe e nunca responde
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return &routes{m: map[routeKey]netip.AddrPort{}, closed: closedTCP(t),
		silent: netip.MustParseAddrPort(pc.LocalAddr().String()), byTarget: map[netip.AddrPort]netip.Addr{}}
}

func (r *routes) set(ip netip.Addr, port int, udp bool, to netip.AddrPort) {
	r.m[routeKey{ip, port, udp}] = to
	r.byTarget[to] = ip
}

func (r *routes) resolve(ip netip.Addr, port int, udp bool) netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := routeKey{ip, port, udp}
	r.order = append(r.order, k)
	if a, ok := r.m[k]; ok {
		return a
	}
	if udp {
		return r.silent
	}
	return r.closed
}

func newTestProber(t *testing.T, c *Catalog, r *routes, mut ...func(*Options)) *Prober {
	t.Helper()
	o := Options{Catalog: c, TCPTimeout: 300 * time.Millisecond, UDPTimeout: 200 * time.Millisecond, UDPResend: 80 * time.Millisecond, resolve: r.resolve}
	for _, m := range mut {
		m(&o)
	}
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// deepOverlap conta as portas de 1 a 1024 que já estão no Padrão.
func deepOverlap(c *Catalog) int {
	n := 0
	for _, p := range c.TCPFor(proto.ProbeModeStandard) {
		if p <= 1024 {
			n++
		}
	}
	return n
}

func TestCatalogShape(t *testing.T) {
	c, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		mode     string
		tcp, udp int
	}{
		{"", ExpectedTCP, ExpectedUDP},
		{proto.ProbeModeQuick, ExpectedTCP, ExpectedUDP},
		{proto.ProbeModeStandard, ExpectedStandardTCP, ExpectedStandardUDP},
		{proto.ProbeModeDeep, ExpectedStandardTCP + 1024 - deepOverlap(c), ExpectedStandardUDP},
	} {
		if tcp, udp := len(c.TCPFor(m.mode)), len(c.UDPFor(m.mode)); tcp != m.tcp || udp != m.udp {
			t.Errorf("modo %q: %d TCP e %d UDP; o §3.2.1 pede %d e %d", m.mode, tcp, udp, m.tcp, m.udp)
		}
	}
	// O Rápido é o Apêndice A da v0.8.5, na ordem do original: as primeiras
	// portas de cada modo maior são as do Rápido.
	quick := c.TCPFor(proto.ProbeModeQuick)
	if quick[0] != 21 || quick[len(quick)-1] != 62078 {
		t.Errorf("Rápido fora da ordem do original: %d ... %d", quick[0], quick[len(quick)-1])
	}
	if deep := c.TCPFor(proto.ProbeModeDeep); !slices.Equal(deep[:len(quick)], quick) {
		t.Error("Profundo não começa pelas portas do Rápido")
	}
	// Portas citadas nas regras de risco do §3.2 precisam estar no catálogo, senão o
	// Risk & Router Inspector nunca as vê abertas.
	for _, p := range []int{21, 23, 2323, 5555, 445, 80, 443, 8443, 9443, 5001} {
		if _, ok := c.tcp(p); !ok {
			t.Errorf("tcp/%d (regra de risco do §3.2) fora do catálogo", p)
		}
	}
	for _, p := range []int{161, 1900} {
		if _, ok := c.udp(p); !ok {
			t.Errorf("udp/%d (regra de risco do §3.2) fora do catálogo", p)
		}
	}
	render := func(port int) [][]byte {
		t.Helper()
		u, _ := c.udp(port)
		out, err := u.Render(PayloadVars{Target: netip.MustParseAddr("192.168.1.20"),
			Local: netip.MustParseAddrPort("192.168.1.5:50123")})
		if err != nil {
			t.Fatalf("udp/%d: %v", port, err)
		}
		return out
	}
	for _, u := range c.UDP {
		if len(render(u.Port)) == 0 || len(render(u.Port)[0]) == 0 || u.Why == "" {
			t.Errorf("udp/%d sem payload ou justificativa", u.Port)
		}
	}
	for _, p := range c.TCP {
		if p.Why == "" {
			t.Errorf("tcp/%d sem justificativa", p.Port)
		}
	}
	// Tamanhos fixos dos protocolos binários, contra erro de digitação no hex.
	for port, size := range map[int]int{53: 17, 123: 48, 137: 50, 5351: 2, 5353: 46, 5683: 21} {
		if b := render(port)[0]; len(b) != size {
			t.Errorf("udp/%d: payload com %d bytes, esperava %d", port, len(b), size)
		}
	}
	// SNMP: descoberta v3 e v2c public, cada um com o comprimento BER certo.
	snmp := render(161)
	if len(snmp) != 2 {
		t.Fatalf("snmp: %d pedidos, esperava 2 (v3 e v2c)", len(snmp))
	}
	for i, b := range snmp {
		if int(b[1]) != len(b)-2 {
			t.Errorf("snmp %d: comprimento BER %d não confere com %d bytes", i+1, b[1], len(b)-2)
		}
	}
	if snmp[0][4] != 3 || snmp[1][4] != 1 {
		t.Errorf("snmp: versões %d e %d, esperava 3 (v3) e 1 (v2c)", snmp[0][4], snmp[1][4])
	}
	// IP do aparelho e IP/porta locais dentro do pedido, como o original.
	if ssdp := string(render(1900)[0]); !strings.Contains(ssdp, "HOST: 192.168.1.20:1900\r\n") {
		t.Errorf("ssdp sem o IP do aparelho no HOST: %q", ssdp)
	}
	sip := string(render(5060)[0])
	for _, want := range []string{"OPTIONS sip:asm@192.168.1.20 SIP/2.0", "Via: SIP/2.0/UDP 192.168.1.5:50123;branch=z9hG4bK",
		"Contact: <sip:asm@192.168.1.5:50123>"} {
		if !strings.Contains(sip, want) {
			t.Errorf("sip sem %q: %q", want, sip)
		}
	}
}

func TestParseCatalogRejects(t *testing.T) {
	for name, y := range map[string]string{
		"sem version":        "tcp: [{port: 1, service: a}]",
		"campo desconhecido": "version: x\ntcp: [{port: 1, service: a, porta: 2}]",
		"porta repetida":     "version: x\ntcp: [{port: 1, service: a}, {port: 1, service: b}]",
		"porta inválida":     "version: x\ntcp: [{port: 70000, service: a}]",
		"udp sem payload":    "version: x\nudp: [{port: 53, service: dns}]",
		"udp hex inválido":   "version: x\nudp: [{port: 53, service: dns, payload_hex: zz}]",
		"udp dois payloads":  "version: x\nudp: [{port: 53, service: dns, payload_hex: '00', payload_text: a}]",
		"modo desconhecido":  "version: x\ntcp: [{port: 1, service: a, mode: total}]",
		"modo udp":           "version: x\nudp: [{port: 53, service: dns, payload_hex: '00', mode: x}]",
		"faixa invertida":    "version: x\ndeep_ranges: [{from: 10, to: 1}]",
		"faixa fora":         "version: x\ndeep_ranges: [{from: 0, to: 10}]",
	} {
		if _, err := ParseCatalog([]byte(y)); err == nil {
			t.Errorf("%s: catálogo deveria ser recusado", name)
		}
	}
}

func TestProbeTCPStates(t *testing.T) {
	r := newRoutes(t)
	a, b := ip("10.0.0.1"), ip("10.0.0.2")
	r.set(a, 22, false, fakeTCP(t))
	r.set(b, 80, false, fakeTCP(t))
	// 10.0.0.2:23 não responde (firewall que descarta): o dial estoura o prazo.
	blackhole := netip.MustParseAddrPort("192.0.2.1:23")
	r.set(b, 23, false, blackhole)
	p := newTestProber(t, testCatalog(t), r, func(o *Options) {
		o.dialTCP = func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr == blackhole {
				return nil, os.ErrDeadlineExceeded
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", addr.String())
		}
	})

	res, err := p.Probe(context.Background(), Request{ProbeID: "p1", Targets: []netip.Addr{a, b}, UDPPorts: []int{}, TCPPorts: []int{22, 23, 80}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ProbeID != "p1" || res.Catalog != "teste" || !slices.Equal(res.TCPPorts, []int{22, 23, 80}) || len(res.UDPPorts) != 0 {
		t.Fatalf("cabeçalho errado: %+v", res)
	}
	ta, tb := res.Targets[0], res.Targets[1]
	if ta.IP != "10.0.0.1" || !slices.Equal(ta.TCPOpen, []int{22}) || ta.TCPClosed != 2 || ta.TCPFiltered != 0 {
		t.Errorf("10.0.0.1: %+v", ta)
	}
	if !slices.Equal(tb.TCPOpen, []int{80}) || tb.TCPClosed != 1 || tb.TCPFiltered != 1 {
		t.Errorf("10.0.0.2: %+v", tb)
	}
}

// Rate-limit (ARCHITECTURE.md §3.2): no máximo PerDevice sondagens simultâneas
// por aparelho, no máximo MaxInFlight no agente, e a ordem "porta por porta".
func TestProbeRateLimit(t *testing.T) {
	const targets, perDevice, maxInFlight = 4, 6, 10
	c := &Catalog{Version: "rl"}
	for p := 1; p <= 30; p++ {
		c.TCP = append(c.TCP, TCPPort{Port: 1000 + p, Service: "x"})
	}
	def, _ := DefaultCatalog()
	snmp, _ := def.udp(161)
	c.UDP = []UDPService{snmp}

	r := newRoutes(t)
	var ips []netip.Addr
	for i := range targets {
		a := netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		ips = append(ips, a)
		srv := fakeTCP(t) // um servidor por aparelho: o dial identifica o aparelho
		for _, p := range c.TCP {
			r.set(a, p.Port, false, srv)
		}
		r.set(a, 161, true, newFakeUDP(t, payloadsOf(t, snmp), false).addr)
	}

	var (
		mu       sync.Mutex
		inflight = map[netip.Addr]int{}
		maxDev   = map[netip.Addr]int{}
		total    int
		maxTotal int
		enter    = func(a netip.Addr) {
			mu.Lock()
			inflight[a]++
			total++
			maxDev[a] = max(maxDev[a], inflight[a])
			maxTotal = max(maxTotal, total)
			mu.Unlock()
		}
		leave = func(a netip.Addr) { mu.Lock(); inflight[a]--; total--; mu.Unlock() }
	)
	p := newTestProber(t, c, r, func(o *Options) {
		o.MaxInFlight = maxInFlight
		o.dialTCP = func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			dev := r.byTarget[addr]
			enter(dev)
			defer leave(dev)
			time.Sleep(15 * time.Millisecond) // aparelho lento: força sobreposição
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", addr.String())
		}
	})
	realUDP := p.o.exchangeUDP
	p.o.exchangeUDP = func(ctx context.Context, addr netip.AddrPort, build buildFunc) (bool, error) {
		dev := r.byTarget[addr]
		enter(dev)
		defer leave(dev)
		return realUDP(ctx, addr, build)
	}

	res, err := p.Probe(context.Background(), Request{ProbeID: "rl", Targets: ips, PerDevice: perDevice})
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range res.Targets {
		if len(tg.TCPOpen) != 30 || len(tg.UDP) != 1 {
			t.Fatalf("%s: %d TCP abertas e %d UDP; esperava 30 e 1", tg.IP, len(tg.TCPOpen), len(tg.UDP))
		}
	}
	for _, a := range ips {
		if maxDev[a] > perDevice {
			t.Errorf("%s: %d sondagens simultâneas, limite %d", a, maxDev[a], perDevice)
		}
	}
	if maxTotal > maxInFlight {
		t.Errorf("%d sondagens simultâneas no agente, limite %d", maxTotal, maxInFlight)
	}
	if maxTotal < 2 {
		t.Errorf("sem paralelismo nenhum (máximo %d): o teste não prova o limite", maxTotal)
	}

	// Ordem "porta por porta": cada porta é sondada em todos os aparelhos antes
	// da próxima. Os despachos respeitam isso mesmo com paralelismo.
	r.mu.Lock()
	order := slices.Clone(r.order)
	r.mu.Unlock()
	if len(order) != targets*31 {
		t.Fatalf("%d sondagens despachadas, esperava %d", len(order), targets*31)
	}
	// Sem paralelismo (MaxInFlight=1), a ordem é exata.
	r.order = nil
	p1 := newTestProber(t, c, r, func(o *Options) { o.MaxInFlight = 1 })
	if _, err := p1.Probe(context.Background(), Request{ProbeID: "seq", Targets: ips, TCPPorts: []int{1001, 1002}, UDPPorts: []int{161}}); err != nil {
		t.Fatal(err)
	}
	var want []routeKey
	for _, port := range []int{1001, 1002} {
		for _, a := range ips {
			want = append(want, routeKey{a, port, false})
		}
	}
	for _, a := range ips {
		want = append(want, routeKey{a, 161, true})
	}
	if !slices.Equal(r.order, want) {
		t.Errorf("ordem de despacho\n got %v\nwant %v", r.order, want)
	}
}

// O limite por aparelho vem da política (max_concurrent_conns): com 2, nunca
// passa de 2, mesmo com um aparelho só e folga no limite global.
func TestProbePerDeviceFromPolicy(t *testing.T) {
	c := &Catalog{Version: "pd"}
	for p := 1; p <= 12; p++ {
		c.TCP = append(c.TCP, TCPPort{Port: 2000 + p, Service: "x"})
	}
	r := newRoutes(t)
	a := ip("10.0.0.9")
	srv := fakeTCP(t)
	for _, p := range c.TCP {
		r.set(a, p.Port, false, srv)
	}
	var cur, peak atomic.Int32
	p := newTestProber(t, c, r, func(o *Options) {
		o.dialTCP = func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			n := cur.Add(1)
			defer cur.Add(-1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", addr.String())
		}
	})
	if _, err := p.Probe(context.Background(), Request{ProbeID: "pd", Targets: []netip.Addr{a}, PerDevice: 2}); err != nil {
		t.Fatal(err)
	}
	if peak.Load() != 2 {
		t.Fatalf("pico de %d conexões simultâneas no aparelho; esperava exatamente 2", peak.Load())
	}
}

// Regra das 2 falhas (ARCHITECTURE.md §3.2): um serviço UDP que respondia só vira
// "parou de responder" após 2 rodadas seguidas sem resposta com o aparelho vivo.
// Aqui o aparelho está sempre vivo: a porta tcp/22 recusa (RST), o que já é sinal
// de vida, como no original.
func TestUDPTwoMissRule(t *testing.T) {
	c := testCatalog(t)
	snmp, _ := c.udp(161)
	r := newRoutes(t)
	a := ip("10.0.0.5")
	srv := newFakeUDP(t, payloadsOf(t, snmp), false)
	r.set(a, 161, true, srv.addr)
	state := NewMemoryState()
	p := newTestProber(t, c, r, func(o *Options) { o.State = state })

	run := func() *proto.ProbeUDP {
		t.Helper()
		res, err := p.Probe(context.Background(), Request{ProbeID: "u", Targets: []netip.Addr{a}, TCPPorts: []int{22}, UDPPorts: []int{161}})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Targets[0].Responsive {
			t.Fatal("aparelho com tcp/22 recusando deveria contar como vivo")
		}
		if len(res.Targets[0].UDP) == 0 {
			return nil
		}
		return &res.Targets[0].UDP[0]
	}

	u := run()
	if u == nil || u.State != proto.UDPOpen || u.Misses != 0 || u.Service != "snmp" || u.LastResponseAt == 0 {
		t.Fatalf("1ª rodada (respondeu): %+v", u)
	}
	firstSeen := u.LastResponseAt

	srv.on.Store(false)
	if u = run(); u == nil || u.State != proto.UDPOpen || u.Misses != 1 || u.LastResponseAt != firstSeen {
		t.Fatalf("1 falha não pode marcar parou de responder: %+v", u)
	}
	if u = run(); u == nil || u.State != proto.UDPStoppedResponding || u.Misses != 2 {
		t.Fatalf("2ª falha seguida deveria marcar parou de responder: %+v", u)
	}
	if u = run(); u != nil {
		t.Fatalf("depois de reportado, o serviço mudo some do resultado: %+v", u)
	}

	// Falhas não seguidas não acumulam: responde, falha, responde, falha = aberto.
	srv.on.Store(true)
	if u = run(); u == nil || u.State != proto.UDPOpen || u.Misses != 0 {
		t.Fatalf("voltou a responder: %+v", u)
	}
	srv.on.Store(false)
	run()
	srv.on.Store(true)
	run()
	srv.on.Store(false)
	if u = run(); u == nil || u.State != proto.UDPOpen || u.Misses != 1 {
		t.Fatalf("falhas intercaladas não podem somar: %+v", u)
	}
	if srv.wrongData.Load() != 0 {
		t.Fatalf("%d datagramas sem o payload do serviço", srv.wrongData.Load())
	}
}

// Um serviço que nunca respondeu não aparece, e a resposta vinda de outra porta
// do mesmo IP conta (SSDP e WS-Discovery fazem isso).
func TestUDPSilentAndOtherSourcePort(t *testing.T) {
	c := testCatalog(t)
	r := newRoutes(t)
	a := ip("10.0.0.6")
	srv := newFakeUDP(t, func(b []byte) bool {
		return bytes.HasPrefix(b, []byte("M-SEARCH * HTTP/1.1\r\nHOST: 10.0.0.6:1900\r\n"))
	}, true)
	r.set(a, 1900, true, srv.addr)
	p := newTestProber(t, c, r)
	res, err := p.Probe(context.Background(), Request{ProbeID: "u", Targets: []netip.Addr{a}, UDPPorts: []int{161, 1900}})
	if err != nil {
		t.Fatal(err)
	}
	got := res.Targets[0].UDP
	if len(got) != 1 || got[0].Port != 1900 || got[0].State != proto.UDPOpen {
		t.Fatalf("esperava só ssdp aberto: %+v", got)
	}
}

// Aparelho dormindo (nada respondeu na rodada) não conta falha UDP, como no
// original (Inventory.RecordPortRun). Só volta a contar quando ele dá sinal de vida.
func TestUDPMuteDeviceDoesNotCountMiss(t *testing.T) {
	c := testCatalog(t)
	snmp, _ := c.udp(161)
	r := newRoutes(t)
	a := ip("10.0.0.11")
	srv := newFakeUDP(t, payloadsOf(t, snmp), false)
	r.set(a, 161, true, srv.addr)
	var asleep atomic.Bool
	state := NewMemoryState()
	p := newTestProber(t, c, r, func(o *Options) {
		o.State = state
		o.dialTCP = func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			if asleep.Load() {
				return nil, os.ErrDeadlineExceeded // sem SYN-ACK nem RST
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", addr.String())
		}
	})
	run := func() proto.ProbeTarget {
		t.Helper()
		res, err := p.Probe(context.Background(), Request{ProbeID: "m", Targets: []netip.Addr{a}, TCPPorts: []int{22, 23}, UDPPorts: []int{161}})
		if err != nil {
			t.Fatal(err)
		}
		return res.Targets[0]
	}
	if tg := run(); !tg.Responsive || len(tg.UDP) != 1 || tg.UDP[0].State != proto.UDPOpen {
		t.Fatalf("1ª rodada: %+v", tg)
	}

	// Aparelho dorme: 3 rodadas sem nada. Nenhuma falha conta.
	asleep.Store(true)
	srv.on.Store(false)
	for i := range 3 {
		tg := run()
		if tg.Responsive || len(tg.UDP) != 0 || tg.TCPFiltered != 2 {
			t.Fatalf("rodada dormindo %d: %+v", i+1, tg)
		}
	}
	if m, ok, _ := state.LoadUDP(DeviceKey(a, ""), 161); !ok || m.Misses != 0 {
		t.Fatalf("aparelho dormindo contou falha: %+v ok=%v", m, ok)
	}

	// Acorda (TCP recusa = vivo) com o SNMP mudo: agora conta.
	asleep.Store(false)
	if tg := run(); !tg.Responsive || len(tg.UDP) != 1 || tg.UDP[0].Misses != 1 || tg.UDP[0].State != proto.UDPOpen {
		t.Fatalf("acordado, 1ª falha: %+v", tg)
	}
	if tg := run(); len(tg.UDP) != 1 || tg.UDP[0].State != proto.UDPStoppedResponding {
		t.Fatalf("acordado, 2ª falha: %+v", tg)
	}
}

// O estado UDP é por aparelho (MAC do cache ARP), não por IP: com DHCP, o IP
// troca de dono e o histórico não pode ir junto.
func TestUDPStateFollowsMAC(t *testing.T) {
	c := testCatalog(t)
	snmp, _ := c.udp(161)
	r := newRoutes(t)
	a, b := ip("10.0.0.12"), ip("10.0.0.13")
	srvA := newFakeUDP(t, payloadsOf(t, snmp), false)
	r.set(a, 161, true, srvA.addr)
	arp := map[netip.Addr]string{a: "AA:BB:CC:00:00:01"}
	var mu sync.Mutex
	state := NewMemoryState()
	p := newTestProber(t, c, r, func(o *Options) {
		o.State = state
		o.ARPTable = func() (map[netip.Addr]string, error) {
			mu.Lock()
			defer mu.Unlock()
			return maps.Clone(arp), nil
		}
	})
	run := func(target netip.Addr) proto.ProbeTarget {
		t.Helper()
		res, err := p.Probe(context.Background(), Request{ProbeID: "mac", Targets: []netip.Addr{target}, TCPPorts: []int{22}, UDPPorts: []int{161}})
		if err != nil {
			t.Fatal(err)
		}
		return res.Targets[0]
	}
	if tg := run(a); len(tg.UDP) != 1 || tg.UDP[0].Misses != 0 {
		t.Fatalf("1ª rodada: %+v", tg)
	}
	if _, ok, _ := state.LoadUDP("mac:aa:bb:cc:00:00:01", 161); !ok {
		t.Fatal("estado deveria estar na chave do MAC")
	}

	// O IP antigo passa para outro aparelho (outro MAC), vivo e sem SNMP: não
	// herda nada.
	srvA.on.Store(false)
	mu.Lock()
	arp = map[netip.Addr]string{a: "aa:bb:cc:00:00:99", b: "aa:bb:cc:00:00:01"}
	mu.Unlock()
	if tg := run(a); len(tg.UDP) != 0 {
		t.Fatalf("outro aparelho no mesmo IP herdou o estado: %+v", tg.UDP)
	}
	// O aparelho original, agora em outro IP, vivo e com SNMP mudo: a falha conta nele.
	if tg := run(b); len(tg.UDP) != 1 || tg.UDP[0].Misses != 1 {
		t.Fatalf("aparelho que trocou de IP perdeu o estado: %+v", tg.UDP)
	}
}

// Sem resposta até UDPResend, o payload é reenviado uma vez (como o original).
func TestUDPResend(t *testing.T) {
	c := testCatalog(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var got atomic.Int32
	go func() { // ignora o 1º datagrama, responde ao 2º
		buf := make([]byte, 2048)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if got.Add(1) >= 2 {
				_, _ = pc.WriteTo([]byte("ok"), from)
			}
		}
	}()
	addr := netip.MustParseAddrPort(pc.LocalAddr().String())

	p := newTestProber(t, c, newRoutes(t), func(o *Options) { o.UDPTimeout, o.UDPResend = 400*time.Millisecond, 100*time.Millisecond })
	replied, err := p.o.exchangeUDP(context.Background(), addr, fixedPayload([]byte("x")))
	if err != nil || !replied || got.Load() != 2 {
		t.Fatalf("com reenvio: replied=%v err=%v datagramas=%d", replied, err, got.Load())
	}

	got.Store(-10) // não responde mais nesta parte
	noResend := newTestProber(t, c, newRoutes(t), func(o *Options) { o.UDPTimeout, o.UDPResend = 150*time.Millisecond, time.Second })
	if replied, err := noResend.o.exchangeUDP(context.Background(), addr, fixedPayload([]byte("x"))); err != nil || replied || got.Load() != -9 {
		t.Fatalf("sem reenvio: replied=%v err=%v contador=%d", replied, err, got.Load())
	}
}

// O estado UDP sobrevive a reinício do agente (SQLite).
func TestUDPStatePersists(t *testing.T) {
	c := testCatalog(t)
	snmp, _ := c.udp(161)
	r := newRoutes(t)
	a := ip("10.0.0.7")
	srv := newFakeUDP(t, payloadsOf(t, snmp), false)
	r.set(a, 161, true, srv.addr)
	path := filepath.Join(t.TempDir(), StateFileName)

	probeOnce := func() proto.ProbeTarget {
		t.Helper()
		st, err := OpenSQLiteState(path, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		p := newTestProber(t, c, r, func(o *Options) { o.State = st })
		res, err := p.Probe(context.Background(), Request{ProbeID: "u", Targets: []netip.Addr{a}, TCPPorts: []int{22}, UDPPorts: []int{161}})
		if err != nil {
			t.Fatal(err)
		}
		return res.Targets[0]
	}
	probeOnce()
	srv.on.Store(false)
	if tg := probeOnce(); len(tg.UDP) != 1 || tg.UDP[0].Misses != 1 {
		t.Fatalf("após reinício: %+v", tg.UDP)
	}
	if tg := probeOnce(); len(tg.UDP) != 1 || tg.UDP[0].State != proto.UDPStoppedResponding {
		t.Fatalf("2ª falha após reinício: %+v", tg.UDP)
	}

	// Memória mais velha que a retenção é apagada ao abrir.
	st, err := OpenSQLiteState(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUDP(DeviceKey(a, ""), 161, UDPMemo{LastResponseMS: time.Now().Add(-40 * 24 * time.Hour).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	st, err = OpenSQLiteState(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, ok, _ := st.LoadUDP(DeviceKey(a, ""), 161); ok {
		t.Fatal("memória antiga deveria ter sido apagada")
	}
}

// Subconjunto pedido pelo servidor: só portas do catálogo, filtradas pelo
// allowed_ports da política local; o resto vai para skipped.
func TestProbePlanFiltersPorts(t *testing.T) {
	r := newRoutes(t)
	p := newTestProber(t, testCatalog(t), r)
	res, err := p.Probe(context.Background(), Request{
		ProbeID: "f", Targets: []netip.Addr{ip("10.0.0.8")},
		TCPPorts: []int{22, 22, 80, 3306}, UDPPorts: []int{161, 1900, 53},
		AllowedPorts: map[int]bool{22: true, 161: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.TCPPorts, []int{22}) || !slices.Equal(res.UDPPorts, []int{161}) {
		t.Fatalf("portas sondadas: tcp=%v udp=%v", res.TCPPorts, res.UDPPorts)
	}
	want := []string{"tcp/3306: fora do catálogo", "udp/53: fora do catálogo", "tcp/80: fora de allowed_ports", "udp/1900: fora de allowed_ports"}
	if !slices.Equal(res.Skipped, want) {
		t.Fatalf("skipped\n got %q\nwant %q", res.Skipped, want)
	}
	for _, k := range r.order {
		if k.port != 22 && k.port != 161 {
			t.Fatalf("sondou porta não permitida: %+v", k)
		}
	}
}

// Cada modo sonda as portas dele e o resultado diz o modo; uma porta da faixa
// do Profundo pode ser pedida pelo número.
func TestProbeModes(t *testing.T) {
	c, err := ParseCatalog([]byte(`version: m
deep_ranges: [{from: 1, to: 4}]
tcp:
  - {port: 80, service: http, why: w}
  - {port: 2, service: dois, why: w, mode: standard}
  - {port: 9000, service: nove, why: w, mode: deep}
udp:
  - {port: 53, service: dns, why: w, payload_hex: "00"}
  - {port: 69, service: tftp, why: w, payload_hex: "00", mode: standard}
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, want string
		tcp, udp   []int
	}{
		{"", proto.ProbeModeQuick, []int{80}, []int{53}},
		{proto.ProbeModeStandard, proto.ProbeModeStandard, []int{80, 2}, []int{53, 69}},
		{proto.ProbeModeDeep, proto.ProbeModeDeep, []int{80, 2, 9000, 1, 3, 4}, []int{53, 69}},
	} {
		p := newTestProber(t, c, newRoutes(t))
		res, err := p.Probe(context.Background(), Request{ProbeID: "m", Mode: tc.mode, Targets: []netip.Addr{ip("10.0.0.9")}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Mode != tc.want || !slices.Equal(res.TCPPorts, tc.tcp) || !slices.Equal(res.UDPPorts, tc.udp) {
			t.Errorf("modo %q: mode=%q tcp=%v udp=%v", tc.mode, res.Mode, res.TCPPorts, res.UDPPorts)
		}
	}
	p := newTestProber(t, c, newRoutes(t))
	res, err := p.Probe(context.Background(), Request{ProbeID: "n", TCPPorts: []int{3, 5}, Targets: []netip.Addr{ip("10.0.0.9")}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.TCPPorts, []int{3}) || !slices.Equal(res.Skipped, []string{"tcp/5: fora do catálogo"}) {
		t.Fatalf("porta da faixa: tcp=%v skipped=%q", res.TCPPorts, res.Skipped)
	}
}

func TestProbeProgressAndCancel(t *testing.T) {
	r := newRoutes(t)
	a := ip("10.0.0.10")
	r.set(a, 22, false, fakeTCP(t))
	var got []proto.ProbeProgress
	var mu sync.Mutex
	p := newTestProber(t, testCatalog(t), r, func(o *Options) { o.ProgressEvery = time.Hour })
	res, err := p.Probe(context.Background(), Request{ProbeID: "pg", CmdID: "cmd_9", Targets: []netip.Addr{a},
		Progress: func(pp proto.ProbeProgress) { mu.Lock(); got = append(got, pp); mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Done != 0 || got[1].Done != 5 || got[1].Total != 5 || got[1].Open != 1 || got[1].CmdID != "cmd_9" {
		t.Fatalf("andamento: %+v", got)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("avisos inesperados: %v", res.Warnings)
	}

	// Cancelada no meio: resultado parcial com aviso, sem contar como falha UDP.
	ctx, cancel := context.WithCancel(context.Background())
	state := NewMemoryState()
	_ = state.SaveUDP(DeviceKey(a, ""), 161, UDPMemo{LastResponseMS: 1})
	p2 := newTestProber(t, testCatalog(t), r, func(o *Options) {
		o.State = state
		o.exchangeUDP = func(ctx context.Context, _ netip.AddrPort, _ buildFunc) (bool, error) {
			cancel()
			<-ctx.Done()
			return false, ctx.Err()
		}
	})
	res, err = p2.Probe(ctx, Request{ProbeID: "c", Targets: []netip.Addr{a}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("sondagem cancelada sem aviso")
	}
	if m, _, _ := state.LoadUDP(DeviceKey(a, ""), 161); m.Misses != 0 {
		t.Fatalf("cancelamento contou como falha UDP: %+v", m)
	}
}

func TestNewRequiresCatalog(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New sem catálogo deveria falhar")
	}
}
