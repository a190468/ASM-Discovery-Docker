// Package discovery é o Discovery Collector do agente (ARCHITECTURE.md §3.2):
// tabela ARP do kernel, ARP sweep leve, mDNS, SSDP, NetBIOS e WS-Discovery em
// cada interface do host que cruza os alvos do RUN_SCAN, com gateway, base OUI e
// detecção de MAC aleatório (bit LAA).
//
// Só CAP_NET_RAW é necessária: o ARP sweep usa AF_PACKET; os demais protocolos
// saem de portas UDP efêmeras e recebem respostas unicast, sem escutar portas
// privilegiadas (137) nem disputar a 5353 com o avahi do host.
package discovery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/proto/oui"
)

// Timing controla o ritmo da varredura. Os padrões mantêm a carga baixa: ~500
// ARP/s, e cada protocolo multicast com uma janela curta de resposta.
type Timing struct {
	ARPInterval time.Duration // entre ARP requests
	ARPWait     time.Duration // espera após o último ARP
	ARPPasses   int           // passadas; a 2ª só para quem não respondeu
	UDPGap      time.Duration // entre datagramas de uma troca
	MDNSWait    time.Duration
	SSDPWait    time.Duration
	WSDWait     time.Duration
	NetBIOSWait time.Duration
	// MaxScan limita a duração total de um RUN_SCAN.
	MaxScan time.Duration
}

// DefaultTiming é o ritmo usado em produção.
var DefaultTiming = Timing{
	ARPInterval: 2 * time.Millisecond,
	ARPWait:     time.Second,
	ARPPasses:   2,
	UDPGap:      2 * time.Millisecond,
	MDNSWait:    1500 * time.Millisecond,
	SSDPWait:    (ssdpMX + 1) * time.Second,
	WSDWait:     2 * time.Second,
	NetBIOSWait: 1500 * time.Millisecond,
	MaxScan:     2 * time.Minute,
}

// maxHostsPerScope é um teto de segurança independente da política (o guard já
// limita por max_targets_per_cmd).
const maxHostsPerScope = 1 << 16

// Options configura o Collector.
type Options struct {
	Net    Net
	OUI    *oui.DB // nil = sem fabricante
	Timing Timing  // zero = DefaultTiming
	Now    func() time.Time
	Logger *slog.Logger
	// HTTPGet busca o XML de descrição UPnP. nil = HTTP direto ao aparelho.
	HTTPGet HTTPGetFunc
}

// Collector executa varreduras, uma por vez.
type Collector struct {
	o   Options
	mu  sync.Mutex
	seq int // varreduras desde o início do processo (ScanResult.SessionSeq)
}

// New cria um Collector.
func New(o Options) *Collector {
	if o.Timing == (Timing{}) {
		o.Timing = DefaultTiming
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.HTTPGet == nil {
		o.HTTPGet = defaultHTTPGet()
	}
	return &Collector{o: o}
}

// Scan varre os alvos. Os CIDRs já passaram pelo guard (política local); nada
// fora deles é tocado ativamente nem entra no resultado. Erros parciais viram
// Warnings; só falhas que impedem qualquer coleta voltam como erro.
func (c *Collector) Scan(ctx context.Context, scanID string, cidrs []string) (*proto.ScanResult, error) {
	targets, err := parseTargets(cidrs)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.o.Timing.MaxScan)
	defer cancel()

	c.seq++
	res := &proto.ScanResult{ScanID: scanID, StartedAt: c.o.Now().UnixMilli(), CIDRs: cidrs, Scopes: []proto.ScanScope{},
		SessionSeq: c.seq}
	ifaces, err := c.o.Net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listar interfaces: %w", err)
	}
	table, err := c.o.Net.ARPTable()
	if err != nil {
		res.Warnings = append(res.Warnings, "tabela ARP do kernel: "+err.Error())
	}
	routes, err := c.o.Net.DefaultRoutes()
	if err != nil {
		res.Warnings = append(res.Warnings, "rotas: "+err.Error())
	}

	covered := make([]bool, len(targets))
	for _, ifc := range ifaces {
		// Pontes de container (docker0, br-<id> do compose) não são a LAN, mesmo
		// que o alvo pedido as cruze: nelas só há o próprio host e containers.
		if proto.IsVirtualInterface(ifc.Name) {
			continue
		}
		var scopeTargets []netip.Prefix
		for i, t := range targets {
			if p, ok := intersect(t, ifc.Prefix); ok {
				scopeTargets = append(scopeTargets, p)
				covered[i] = true
			}
		}
		if len(scopeTargets) == 0 {
			continue
		}
		scope, warns := c.scanScope(ctx, ifc, scopeTargets, table, routes)
		res.Scopes = append(res.Scopes, scope)
		res.Warnings = append(res.Warnings, warns...)
	}
	for i, t := range targets {
		if !covered[i] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: nenhuma interface do host está nessa sub-rede", t))
		}
	}
	if ctx.Err() != nil {
		res.Warnings = append(res.Warnings, "varredura interrompida: "+ctx.Err().Error())
	}
	res.FinishedAt = c.o.Now().UnixMilli()
	return res, nil
}

type devAcc struct {
	ip      netip.Addr
	mac     net.HardwareAddr
	alts    []net.HardwareAddr // outras placas que responderam pelo mesmo IP
	sources []string
	mdns    *proto.MDNSInfo
	ssdp    *proto.SSDPInfo
	netbios *proto.NetBIOSInfo
	wsd     *proto.WSDInfo
	rtt     time.Duration
	rttOK   bool
}

func (d *devAcc) addSource(s string) {
	if !slices.Contains(d.sources, s) {
		d.sources = append(d.sources, s)
	}
}

// maxAltMACs limita as placas extras guardadas por IP.
const maxAltMACs = 4

func (d *devAcc) addAlt(mac net.HardwareAddr) {
	same := func(m net.HardwareAddr) bool { return bytes.Equal(m, mac) }
	if !same(d.mac) && !slices.ContainsFunc(d.alts, same) && len(d.alts) < maxAltMACs {
		d.alts = append(d.alts, mac)
	}
}

func (c *Collector) scanScope(ctx context.Context, ifc Iface, targets []netip.Prefix, table []ARPEntry,
	routes []Route) (proto.ScanScope, []string) {
	var warns []string
	warn := func(what string, err error) {
		if err != nil && !errors.Is(err, context.Canceled) {
			warns = append(warns, fmt.Sprintf("%s: %s: %v", ifc.Name, what, err))
		}
	}
	inScope := func(ip netip.Addr) bool {
		for _, t := range targets {
			if t.Contains(ip) {
				return true
			}
		}
		return false
	}
	scope := proto.ScanScope{Interface: ifc.Name, VLANID: ifc.VLAN, Subnet: ifc.Prefix.String(), AgentIP: ifc.Addr.String(),
		AgentMAC: FormatMAC(ifc.MAC)}

	devs := map[netip.Addr]*devAcc{}
	get := func(ip netip.Addr) *devAcc {
		d := devs[ip]
		if d == nil {
			d = &devAcc{ip: ip}
			devs[ip] = d
		}
		return d
	}
	if inScope(ifc.Addr) {
		d := get(ifc.Addr)
		d.mac = ifc.MAC
		d.addSource(proto.SourceSelf)
	}
	addARP := func(entries []ARPEntry, source string) {
		for _, e := range entries {
			if e.Device != ifc.Name || !inScope(e.IP) || e.IP == ifc.Addr || IsMulticastMAC(e.MAC) {
				continue
			}
			d := get(e.IP)
			switch swept := slices.Contains(d.sources, proto.SourceARPSweep); {
			case d.mac == nil, source == proto.SourceARPSweep && !swept:
				// A resposta de agora vale mais que a tabela do kernel.
				d.mac = e.MAC
			case source == proto.SourceARPSweep:
				d.addAlt(e.MAC)
			}
			d.addSource(source)
		}
	}
	addARP(table, proto.SourceARPTable)

	// ARP sweep: até ARPPasses passadas, cada uma só com quem ainda não respondeu.
	hosts := enumerateHosts(targets, ifc.Addr)
	pending := hosts
	for pass := 0; pass < c.o.Timing.ARPPasses && len(pending) > 0 && ctx.Err() == nil; pass++ {
		replies, err := c.o.Net.ARPSweep(ctx, ifc, pending, c.o.Timing.ARPInterval, c.o.Timing.ARPWait)
		if err != nil {
			warn("ARP sweep", err)
			if len(replies) == 0 {
				break
			}
		}
		scope.Swept = true
		addARP(replies, proto.SourceARPSweep)
		pending = slices.DeleteFunc(slices.Clone(pending), func(ip netip.Addr) bool {
			d := devs[ip]
			return d != nil && slices.Contains(d.sources, proto.SourceARPSweep)
		})
	}

	live := make([]netip.Addr, 0, len(devs))
	for ip := range devs {
		if ip != ifc.Addr {
			live = append(live, ip)
		}
	}
	slices.SortFunc(live, netip.Addr.Compare)

	// Protocolos de nome/serviço em paralelo: cada um tem seu socket.
	mdnsC, ssdpC, wsdC, nbC := newMDNSCollector(), newSSDPCollector(), newWSDCollector(), newNetBIOSCollector()
	mdnsDirect := newMDNSCollector()
	rtt := newRTTTracker()
	stats := &proto.ScanStats{}
	var smu sync.Mutex
	// xchg é o UDPExchange com contagem de pacotes e erros de socket para o
	// log da sessão.
	xchg := func(kind string, ex Exchange) ([]Packet, error) {
		ex.OnSendError = func(_ int, err error) {
			smu.Lock()
			stats.SocketErrors++
			stats.LastSocketError = err.Error()
			smu.Unlock()
		}
		pkts, err := c.o.Net.UDPExchange(ctx, ifc, ex)
		smu.Lock()
		switch kind {
		case proto.SourceMDNS:
			stats.PacketsMDNS += len(pkts)
		case proto.SourceSSDP:
			stats.PacketsSSDP += len(pkts)
		case proto.SourceNetBIOS:
			stats.PacketsNetBIOS += len(pkts)
		case proto.SourceWSD:
			stats.PacketsWSD += len(pkts)
		}
		smu.Unlock()
		return pkts, err
	}
	var wg sync.WaitGroup
	var wmu sync.Mutex
	run := func(name string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil {
				wmu.Lock()
				warn(name, err)
				wmu.Unlock()
			}
		}()
	}
	t := c.o.Timing
	run("mDNS", func() error {
		out := toDatagrams(mdnsGroup, append(mdnsBrowseQueries(), mdnsReverseQueries(live)...))
		pkts, err := xchg(proto.SourceMDNS, Exchange{Out: out, Gap: t.UDPGap, Wait: t.MDNSWait, TTL: 255})
		for _, p := range pkts {
			mdnsC.Add(p.Src, p.Payload)
		}
		if err != nil {
			return err
		}
		if extra := mdnsC.NewServiceTypes(); len(extra) > 0 && ctx.Err() == nil {
			pkts, err = xchg(proto.SourceMDNS, Exchange{Out: toDatagrams(mdnsGroup, mdnsQuestionsPTR(extra)),
				Gap: t.UDPGap, Wait: t.MDNSWait, TTL: 255})
			for _, p := range pkts {
				mdnsC.Add(p.Src, p.Payload)
			}
		}
		return err
	})
	run("SSDP", func() error {
		pkts, err := xchg(proto.SourceSSDP, Exchange{Out: toDatagrams(ssdpGroup, ssdpQueries()),
			Gap: 100 * time.Millisecond, Wait: t.SSDPWait, TTL: 2})
		for _, p := range pkts {
			ssdpC.Add(p.Src, p.Payload)
		}
		if ctx.Err() == nil {
			fetchDescriptions(ctx, c.o.HTTPGet, ssdpC.Result(), inScope, func(msg string, args ...any) {
				c.o.Logger.Debug(msg, args...)
			})
		}
		return err
	})
	run("WS-Discovery", func() error {
		pkts, err := xchg(proto.SourceWSD, Exchange{Out: toDatagrams(wsdGroup, [][]byte{wsdProbe(newUUID())}),
			Wait: t.WSDWait, TTL: 1})
		for _, p := range pkts {
			wsdC.Add(p.Src, p.Payload)
		}
		return err
	})
	if len(live) > 0 {
		run("NetBIOS", func() error {
			out := make([]Datagram, 0, len(live))
			for i, ip := range live {
				out = append(out, Datagram{Dst: netip.AddrPortFrom(ip, nbPort), Payload: netbiosQuery(uint16(i))}) //nolint:gosec // id só varia
			}
			sent := rtt.exchange(out)
			pkts, err := xchg(proto.SourceNetBIOS, Exchange{Out: out, Gap: t.UDPGap, Wait: t.NetBIOSWait, OnSent: sent.onSent})
			for _, p := range pkts {
				nbC.Add(p.Src, p.Payload)
			}
			sent.observe(pkts)
			return err
		})
		run("mDNS direto", func() error {
			out := mdnsDirectQueries(live)
			sent := rtt.exchange(out)
			pkts, err := xchg(proto.SourceMDNS, Exchange{Out: out, Gap: t.UDPGap, Wait: t.MDNSWait, OnSent: sent.onSent})
			for _, p := range pkts {
				mdnsDirect.Add(p.Src, p.Payload)
			}
			sent.observe(pkts)
			return err
		})
	}
	wg.Wait()

	mdnsRes := mdnsC.Result()
	for ip, info := range mdnsDirect.Result() {
		if mdnsRes[ip] == nil {
			mdnsRes[ip] = info
		} else if mdnsRes[ip].Hostname == "" {
			mdnsRes[ip].Hostname = info.Hostname
		}
	}
	for ip, info := range mdnsRes {
		if inScope(ip) {
			d := get(ip)
			d.mdns = info
			d.addSource(proto.SourceMDNS)
		}
	}
	for ip, d := range rtt.result() {
		if dev := devs[ip]; dev != nil {
			dev.rtt, dev.rttOK = d, true
		}
	}
	for ip, info := range ssdpC.Result() {
		if inScope(ip) {
			d := get(ip)
			d.ssdp = info
			d.addSource(proto.SourceSSDP)
		}
	}
	for ip, info := range wsdC.Result() {
		if inScope(ip) {
			d := get(ip)
			d.wsd = info
			d.addSource(proto.SourceWSD)
		}
	}
	for ip, info := range nbC.Result() {
		if inScope(ip) {
			d := get(ip)
			d.netbios = info
			d.addSource(proto.SourceNetBIOS)
		}
	}

	// As trocas UDP fazem o kernel resolver ARP dos vizinhos: uma segunda leitura
	// da tabela preenche MACs de quem só apareceu por mDNS/SSDP/WSD.
	if after, err := c.o.Net.ARPTable(); err == nil {
		for _, e := range after {
			if d := devs[e.IP]; d != nil && d.mac == nil && e.Device == ifc.Name && !IsMulticastMAC(e.MAC) {
				d.mac = e.MAC
				d.addSource(proto.SourceARPTable)
			}
		}
	}

	// Gateway: rota padrão por esta interface, com gateway dentro da sub-rede.
	// O MAC vem do que já foi coletado ou da tabela ARP (leitura passiva), mesmo
	// que o gateway esteja fora dos alvos do RUN_SCAN.
	for _, r := range sortedRoutes(routes) {
		if r.Device != ifc.Name || !ifc.Prefix.Contains(r.Gateway) {
			continue
		}
		scope.GatewayIP = r.Gateway.String()
		if d := devs[r.Gateway]; d != nil && d.mac != nil {
			scope.GatewayMAC = FormatMAC(d.mac)
		} else {
			for _, e := range table {
				if e.IP == r.Gateway && e.Device == ifc.Name {
					scope.GatewayMAC = FormatMAC(e.MAC)
				}
			}
		}
		break
	}

	for _, e := range table {
		if e.Device == ifc.Name && inScope(e.IP) && !IsMulticastMAC(e.MAC) {
			stats.ARPTable++
		}
	}
	scope.Stats = stats

	scope.Devices = make([]proto.ScanDevice, 0, len(devs))
	for _, d := range devs {
		if slices.Contains(d.sources, proto.SourceARPSweep) {
			stats.ARPSweep++
		}
		sd := proto.ScanDevice{IP: d.ip.String(), MAC: FormatMAC(d.mac), Sources: d.sources,
			MDNS: d.mdns, SSDP: d.ssdp, NetBIOS: d.netbios, WSD: d.wsd,
			IsGateway: scope.GatewayIP == d.ip.String()}
		for _, m := range d.alts {
			sd.AltMACs = append(sd.AltMACs, FormatMAC(m))
		}
		if d.rttOK {
			sd.RTTMs = rttMs(d.rtt)
		}
		if d.mac != nil {
			sd.PrivateMAC = IsLocallyAdministered(d.mac)
			sd.Vendor = c.o.OUI.Lookup(d.mac)
		}
		slices.Sort(sd.Sources)
		scope.Devices = append(scope.Devices, sd)
	}
	slices.SortFunc(scope.Devices, func(a, b proto.ScanDevice) int {
		return netip.MustParseAddr(a.IP).Compare(netip.MustParseAddr(b.IP))
	})
	c.o.Logger.Info("escopo varrido", "interface", ifc.Name, "subnet", scope.Subnet, "devices", len(scope.Devices),
		"gateway_mac", scope.GatewayMAC, "warnings", len(warns))
	return scope, warns
}

func sortedRoutes(rs []Route) []Route {
	out := slices.Clone(rs)
	slices.SortStableFunc(out, func(a, b Route) int { return cmp.Compare(a.Metric, b.Metric) })
	return out
}

func toDatagrams(dst netip.AddrPort, payloads [][]byte) []Datagram {
	out := make([]Datagram, 0, len(payloads))
	for _, p := range payloads {
		out = append(out, Datagram{Dst: dst, Payload: p})
	}
	return out
}

func parseTargets(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		return nil, errors.New("RUN_SCAN sem alvos")
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Unmap().Is4() {
			return nil, fmt.Errorf("alvo %q: só CIDR IPv4 é suportado", s)
		}
		out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	return out, nil
}

// intersect devolve a interseção de dois prefixos (disjuntos ou contidos).
func intersect(a, b netip.Prefix) (netip.Prefix, bool) {
	if !a.Overlaps(b) {
		return netip.Prefix{}, false
	}
	if a.Bits() >= b.Bits() {
		return a, true
	}
	return b, true
}

// enumerateHosts lista os endereços de host dos prefixos, sem rede/broadcast
// (exceto /31 e /32) e sem o próprio IP do agente.
func enumerateHosts(ps []netip.Prefix, self netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, p := range ps {
		first := p.Addr()
		last := lastAddr(p)
		if p.Bits() <= 30 {
			first, last = first.Next(), last.Prev()
		}
		for ip := first; ip.IsValid() && ip.Compare(last) <= 0 && len(out) < maxHostsPerScope; ip = ip.Next() {
			if ip != self && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], binary.BigEndian.Uint32(a[:])|host)
	return netip.AddrFrom4(out)
}

// rttTracker mede o tempo de resposta como o original (DeviceScanner): da hora
// do envio unicast a um IP até a primeira resposta vinda dele. Com duas trocas
// (NBSTAT e mDNS direto), fica a menor medida.
type rttTracker struct {
	mu   sync.Mutex
	best map[netip.Addr]time.Duration
}

func newRTTTracker() *rttTracker { return &rttTracker{best: map[netip.Addr]time.Duration{}} }

type rttExchange struct {
	t    *rttTracker
	out  []Datagram
	mu   sync.Mutex
	sent map[netip.Addr]time.Time
}

func (r *rttTracker) exchange(out []Datagram) *rttExchange {
	return &rttExchange{t: r, out: out, sent: map[netip.Addr]time.Time{}}
}

func (e *rttExchange) onSent(i int, at time.Time) {
	if i < 0 || i >= len(e.out) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	ip := e.out[i].Dst.Addr()
	if _, ok := e.sent[ip]; !ok {
		e.sent[ip] = at
	}
}

// observe usa a primeira resposta de cada IP desta troca.
func (e *rttExchange) observe(pkts []Packet) {
	e.mu.Lock()
	defer e.mu.Unlock()
	seen := map[netip.Addr]bool{}
	for _, p := range pkts {
		sentAt, ok := e.sent[p.Src]
		if !ok || seen[p.Src] || p.At.IsZero() {
			continue
		}
		seen[p.Src] = true
		d := max(p.At.Sub(sentAt), 0)
		e.t.mu.Lock()
		if cur, ok := e.t.best[p.Src]; !ok || d < cur {
			e.t.best[p.Src] = d
		}
		e.t.mu.Unlock()
	}
}

func (r *rttTracker) result() map[netip.Addr]time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.best
}

// rttMs arredonda para 0,1 ms; medida abaixo disso vira 0,1 para não sumir do
// JSON (0 = sem medida).
func rttMs(d time.Duration) float64 {
	return max(math.Round(float64(d.Microseconds())/100)/10, 0.1)
}
