// Package isolation faz o teste de isolamento da rede de visitantes no modo
// "2ª interface" (IsolationTester do v0.8.5, ARCHITECTURE.md §3.2): o host do
// agente tem uma interface na rede de visitantes (guest_interfaces da política
// local) e, saindo por ela, tenta alcançar os aparelhos da rede principal com
// ARP (na mesma faixa), 1 eco ICMP e um SYN em até 3 portas já vistas abertas. Só conexão: nada de
// dados, senha ou mudança no roteador. O agente relata o que respondeu; o
// veredito (isolada, vaza, inconclusivo) é do servidor.
package isolation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/proto"
)

// Frame é um pacote IPv4 para sair pela interface rumo ao MAC do próximo salto.
type Frame struct {
	DstMAC net.HardwareAddr
	Packet []byte
}

// Net é o acesso à rede que o teste usa (SystemNet no Linux; falso nos testes).
type Net interface {
	// Interface devolve a interface pelo nome. ErrDown se desligada ou
	// ausente; ErrNoAddress se ligada sem IPv4.
	Interface(name string) (discovery.Iface, error)
	// Interfaces lista as interfaces do host (rede principal e de visitantes).
	Interfaces() ([]discovery.Iface, error)
	// SSID é o nome do Wi-Fi em que ifc está; vazio se não for Wi-Fi ou não der para ler.
	SSID(ifc discovery.Iface) string
	DefaultRoutes() ([]discovery.Route, error)
	ARPSweep(ctx context.Context, ifc discovery.Iface, targets []netip.Addr, interval, wait time.Duration) ([]discovery.ARPEntry, error)
	// Exchange manda os frames por ifc, um a cada interval, e devolve os
	// pacotes IPv4 recebidos até wait depois do último, por qualquer interface:
	// com as duas redes na mesma faixa, a resposta pode voltar pelo cabo.
	Exchange(ctx context.Context, ifc discovery.Iface, frames []Frame, interval, wait time.Duration) ([][]byte, error)
}

var (
	ErrDown      = errors.New("interface desligada ou ausente")
	ErrNoAddress = errors.New("interface sem IPv4")
)

// Tempos do original: ping com 1 s de espera, conexão TCP com 2 s.
const (
	arpWait      = time.Second
	arpPasses    = 3 // Wi-Fi perde broadcast: só quem não respondeu é repetido
	sendInterval = 2 * time.Millisecond
	replyWait    = 2 * time.Second
)

// Tester roda o teste.
type Tester struct {
	Net Net
	Now func() time.Time
}

// Request é um ISOLATION_TEST já aprovado pelo guard.
type Request struct {
	Test proto.IsolationTest
	// Interfaces: guest_interfaces da política local, em ordem de preferência.
	Interfaces []string
	// PortAllowed: allowed_ports da política (nil = todas).
	PortAllowed func(int) bool
}

// Run executa o teste e nunca falha: problemas vão em Error.
func (t *Tester) Run(ctx context.Context, req Request) *proto.IsolationResult {
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	res := &proto.IsolationResult{TestID: req.Test.TestID, DetectOnly: req.Test.DetectOnly, StartedAt: now().UnixMilli()}
	defer func() { res.FinishedAt = now().UnixMilli() }()

	ifc, err := t.pick(req.Interfaces, res)
	if err != nil {
		return res
	}
	res.Interface, res.GuestIP, res.GuestSubnet = ifc.Name, ifc.Addr.String(), ifc.Prefix.String()
	res.SSID = t.Net.SSID(ifc)

	gw, gwMAC := t.gateway(ctx, ifc)
	if gw.IsValid() {
		res.GuestGatewayIP = gw.String()
	}
	if gwMAC != nil {
		res.GuestGatewayMAC = gwMAC.String()
	}
	if req.Test.DetectOnly {
		if gwMAC == nil {
			res.Error = proto.IsolationNoGateway
		}
		return res
	}

	online := t.online(ctx, req)

	// Próximo salto de cada alvo: na mesma sub-rede, o próprio alvo (pelo
	// ARP, que também diz quem respondeu) ou, sem resposta, o gateway; fora
	// dela, sempre o gateway da interface.
	var local []netip.Addr
	for _, tg := range req.Test.Targets {
		ip, _ := netip.ParseAddr(tg.IP)
		if ifc.Prefix.Contains(ip.Unmap()) {
			local = append(local, ip.Unmap())
		}
	}
	seen, err := t.sweep(ctx, ifc, local)
	if err != nil && len(seen) == 0 {
		res.Detail = "ARP na interface de visitantes: " + err.Error()
	}

	ident := uint16(rand.N(1 << 16))        //nolint:gosec // só identifica as respostas deste teste
	sport0 := 40000 + uint16(rand.N(20000)) //nolint:gosec // idem
	var frames []Frame
	type key struct {
		ip   netip.Addr
		port uint16
	}
	sports := map[uint16]key{}
	byIP := map[netip.Addr]*proto.IsolationTargetResult{}
	res.Targets = make([]proto.IsolationTargetResult, 0, len(req.Test.Targets))
	for _, tg := range req.Test.Targets {
		res.Targets = append(res.Targets, proto.IsolationTargetResult{IP: tg.IP})
	}
	n := uint16(0)
	for i, tg := range req.Test.Targets {
		r := &res.Targets[i]
		ip, _ := netip.ParseAddr(tg.IP)
		ip = ip.Unmap()
		byIP[ip] = r
		hop := gwMAC
		if ifc.Prefix.Contains(ip) {
			if macs := seen[ip]; len(macs) > 0 {
				hop = macs[0]
				r.SeenMAC = hop.String()
				if len(macs) > 1 {
					for _, m := range macs {
						r.SeenMACs = append(r.SeenMACs, m.String())
					}
				}
			} else {
				r.ViaGateway = gwMAC != nil
			}
		}
		if on, ok := online[ip]; ok {
			r.Online = &on
		}
		for _, p := range tg.Ports {
			if req.PortAllowed != nil && !req.PortAllowed(p) {
				r.Skipped = append(r.Skipped, p)
			}
		}
		if hop == nil {
			continue // ninguém para entregar: não alcança
		}
		frames = append(frames, Frame{DstMAC: hop, Packet: echoRequest(ifc.Addr, ip, ident, uint16(i))}) //nolint:gosec // até 61 alvos
		for _, p := range tg.Ports {
			if req.PortAllowed != nil && !req.PortAllowed(p) {
				continue
			}
			sp := sport0 + n
			n++
			sports[sp] = key{ip, uint16(p)}                                                                            //nolint:gosec // porta validada pelo guard
			frames = append(frames, Frame{DstMAC: hop, Packet: synPacket(ifc.Addr, ip, sp, uint16(p), rand.Uint32())}) //nolint:gosec // idem
		}
	}
	if len(frames) == 0 {
		if gwMAC == nil {
			res.Error = proto.IsolationNoGateway
		}
		return res
	}
	pkts, err := t.Net.Exchange(ctx, ifc, frames, sendInterval, replyWait)
	if err != nil && len(pkts) == 0 {
		res.Error, res.Detail = proto.IsolationSocket, err.Error()
		return res
	}
	open := map[key]bool{}
	for _, b := range pkts {
		rp, ok := parseReply(b, ifc.Addr, ident)
		if !ok {
			continue
		}
		r := byIP[rp.src]
		if r == nil {
			continue
		}
		if rp.echo {
			r.Ping = true
		}
		if rp.synAck {
			k, ok := sports[rp.dport]
			if ok && k.ip == rp.src && k.port == rp.port && !open[k] {
				open[k] = true
				r.Open = append(r.Open, int(rp.port))
			}
		}
	}
	return res
}

// sweep pergunta por ARP quem tem cada IP, repetindo para quem não respondeu.
// Guarda todos os MACs que responderam por um IP.
func (t *Tester) sweep(ctx context.Context, ifc discovery.Iface, ips []netip.Addr) (map[netip.Addr][]net.HardwareAddr, error) {
	seen := map[netip.Addr][]net.HardwareAddr{}
	var firstErr error
	for pass := 0; pass < arpPasses && len(ips) > 0 && ctx.Err() == nil; pass++ {
		entries, err := t.Net.ARPSweep(ctx, ifc, ips, sendInterval, arpWait)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, e := range entries {
			if !slices.ContainsFunc(seen[e.IP], func(m net.HardwareAddr) bool { return bytes.Equal(m, e.MAC) }) {
				seen[e.IP] = append(seen[e.IP], e.MAC)
			}
		}
		var left []netip.Addr
		for _, ip := range ips {
			if len(seen[ip]) == 0 {
				left = append(left, ip)
			}
		}
		ips = left
	}
	return seen, firstErr
}

// online diz quais alvos respondem agora pela interface da rede principal: sem
// isso, um aparelho desligado pareceria isolado. Alvo fora das sub-redes do
// host, ou cuja varredura falhou, fica de fora do mapa.
func (t *Tester) online(ctx context.Context, req Request) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	ifaces, _ := t.Net.Interfaces()
	for _, ifc := range ifaces {
		if slices.Contains(req.Interfaces, ifc.Name) {
			continue
		}
		var ips []netip.Addr
		for _, tg := range req.Test.Targets {
			ip, _ := netip.ParseAddr(tg.IP)
			ip = ip.Unmap()
			if _, done := out[ip]; !done && ifc.Prefix.Contains(ip) {
				ips = append(ips, ip)
			}
		}
		seen, err := t.sweep(ctx, ifc, ips)
		if ctx.Err() != nil {
			break
		}
		for _, ip := range ips {
			if len(seen[ip]) > 0 {
				out[ip] = true
			} else if err == nil {
				out[ip] = false
			}
		}
	}
	return out
}

func (t *Tester) pick(names []string, res *proto.IsolationResult) (discovery.Iface, error) {
	var lastErr error
	for _, name := range names {
		ifc, err := t.Net.Interface(name)
		if err == nil {
			return ifc, nil
		}
		if lastErr == nil || errors.Is(err, ErrNoAddress) {
			lastErr = err
			res.Interface = name
		}
	}
	switch {
	case errors.Is(lastErr, ErrNoAddress):
		res.Error = proto.IsolationNoAddress
	default:
		res.Error = proto.IsolationNoInterface
	}
	if lastErr != nil {
		res.Detail = lastErr.Error()
	} else {
		lastErr = errors.New("nenhuma interface de visitantes")
	}
	return discovery.Iface{}, lastErr
}

// gateway é a rota padrão da interface de visitantes (menor métrica) e o MAC
// dele pelo ARP.
func (t *Tester) gateway(ctx context.Context, ifc discovery.Iface) (netip.Addr, net.HardwareAddr) {
	routes, _ := t.Net.DefaultRoutes()
	var gw netip.Addr
	best := -1
	for _, r := range routes {
		if r.Device == ifc.Name && (best < 0 || r.Metric < best) {
			gw, best = r.Gateway, r.Metric
		}
	}
	if !gw.IsValid() {
		return gw, nil
	}
	seen, _ := t.sweep(ctx, ifc, []netip.Addr{gw})
	if macs := seen[gw]; len(macs) > 0 {
		return gw, macs[0]
	}
	return gw, nil
}

// String ajuda nos logs.
func (r Request) String() string {
	return fmt.Sprintf("teste %s, %d alvos, interfaces %v", r.Test.TestID, len(r.Test.Targets), r.Interfaces)
}
