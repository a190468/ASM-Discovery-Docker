// Package prober é o Controlled Port Prober do agente (ARCHITECTURE.md §3.2):
// sonda as portas TCP e os serviços UDP do catálogo (catalog.yaml) nos aparelhos
// pedidos por um PROBE_PORTS, sem derrubar IoT frágil.
//
// Ritmo:
//   - As sondagens saem na ordem "porta por porta": a porta 1 em todos os
//     aparelhos, depois a porta 2 em todos, e assim por diante. Entre duas
//     conexões ao mesmo aparelho passam as dos demais.
//   - Cada aparelho tem no máximo PerDevice sondagens em andamento (padrão 6,
//     o max_concurrent_conns da política), e o agente inteiro no máximo
//     MaxInFlight.
//
// TCP é connect() simples: aberta (handshake completo, fechada na hora),
// fechada (RST) ou filtrada (sem resposta no prazo). Nada é enviado.
//
// UDP manda o(s) pedido(s) específico(s) do serviço, montados na hora (IDs
// sorteados, IP do aparelho e IP/porta locais quando o protocolo pede; ver
// payload.go), a partir de uma porta efêmera
// (reenviando uma vez se não houver resposta) e espera uma resposta do IP do
// aparelho. Silêncio em UDP é ambíguo (perda de pacote, aparelho dormindo), então
// vale a regra das 2 falhas do original: um serviço que já respondeu só passa a
// "parou de responder" depois de 2 rodadas seguidas sem resposta em que o
// aparelho deu sinal de vida (alguma TCP aberta ou recusada, ou outro UDP
// respondeu). Aparelho mudo na rodada não conta falha. O estado é por aparelho
// (MAC, pelo cache ARP do kernel) num StateStore e sobrevive a reinícios.
//
// Nenhuma capability é necessária: TCP connect e UDP de porta efêmera rodam
// como qualquer processo. O agente continua só com NET_RAW, que é da descoberta.
package prober

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Valores padrão.
const (
	DefaultPerDevice   = 6
	DefaultMaxInFlight = 32 // como o original: min(32, aparelhos × 6)
	DefaultTCPTimeout  = 1500 * time.Millisecond
	DefaultUDPTimeout  = 2500 * time.Millisecond
	// DefaultUDPResend: sem resposta até aqui, o payload é reenviado uma vez
	// (como o original, contra perda de pacote no Wi-Fi).
	DefaultUDPResend     = 900 * time.Millisecond
	DefaultProgressEvery = 2 * time.Second
	DefaultMaxProbe      = 20 * time.Minute
	// DefaultMaxProbeDeep é o teto do modo Profundo (~1.240 TCP por aparelho).
	DefaultMaxProbeDeep = 45 * time.Minute
	// UDPMissesToStop é a regra das 2 falhas (ARCHITECTURE.md §3.2).
	UDPMissesToStop = 2
)

// Options configura o Prober.
type Options struct {
	Catalog *Catalog
	// State guarda o histórico UDP. nil = em memória (perde-se ao reiniciar).
	State StateStore
	// MaxInFlight limita as sondagens simultâneas no agente inteiro.
	MaxInFlight int
	TCPTimeout  time.Duration
	UDPTimeout  time.Duration
	// UDPResend é quando reenviar o payload sem resposta. ≥ UDPTimeout = sem reenvio.
	UDPResend     time.Duration
	ProgressEvery time.Duration
	// ARPTable devolve IP → MAC do cache ARP do kernel (consultado depois da
	// rodada, quando as próprias sondagens já o preencheram). É a chave do estado
	// UDP por aparelho. nil = estado por IP.
	ARPTable func() (map[netip.Addr]string, error)
	// MaxProbe limita a duração total de um PROBE_PORTS; MaxProbeDeep, a do
	// modo Profundo.
	MaxProbe     time.Duration
	MaxProbeDeep time.Duration
	// Rand alimenta os valores sorteados dos payloads UDP. nil = crypto/rand.
	Rand   io.Reader
	Now    func() time.Time
	Logger *slog.Logger

	// Ganchos de teste. nil = rede de verdade.
	dialTCP     func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	exchangeUDP func(ctx context.Context, addr netip.AddrPort, build buildFunc) (bool, error)
	// resolve troca o endereço de destino (testes apontam IPs fictícios para
	// servidores falsos em 127.0.0.1).
	resolve func(ip netip.Addr, port int, udp bool) netip.AddrPort
}

// buildFunc monta os datagramas de uma sondagem UDP depois que a porta local
// existe (o SIP leva o IP e a porta locais no pedido).
type buildFunc func(local netip.AddrPort) ([][]byte, error)

// Request é um PROBE_PORTS já aprovado pelo guard.
type Request struct {
	ProbeID string
	CmdID   string
	Targets []netip.Addr
	// TCPPorts/UDPPorts vazios = as portas do modo Mode no catálogo.
	TCPPorts []int
	UDPPorts []int
	// Mode é proto.ProbeMode* (vazio = Rápido).
	Mode string
	// AllowedPorts é o allowed_ports da política efetiva (nil = qualquer).
	AllowedPorts map[int]bool
	// PerDevice é o max_concurrent_conns da política efetiva (0 = padrão).
	PerDevice int
	// Progress recebe o andamento (pode ser nil).
	Progress func(proto.ProbeProgress)
}

// Prober executa sondagens, uma por vez.
type Prober struct {
	o  Options
	mu sync.Mutex
}

// New cria um Prober.
func New(o Options) (*Prober, error) {
	if o.Catalog == nil {
		return nil, errors.New("prober sem catálogo")
	}
	if o.State == nil {
		o.State = NewMemoryState()
	}
	o.MaxInFlight = cmp.Or(max(o.MaxInFlight, 0), DefaultMaxInFlight)
	o.TCPTimeout = cmp.Or(max(o.TCPTimeout, 0), DefaultTCPTimeout)
	o.UDPTimeout = cmp.Or(max(o.UDPTimeout, 0), DefaultUDPTimeout)
	o.UDPResend = cmp.Or(max(o.UDPResend, 0), DefaultUDPResend)
	o.ProgressEvery = cmp.Or(max(o.ProgressEvery, 0), DefaultProgressEvery)
	o.MaxProbe = cmp.Or(max(o.MaxProbe, 0), DefaultMaxProbe)
	o.MaxProbeDeep = cmp.Or(max(o.MaxProbeDeep, 0), DefaultMaxProbeDeep)
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	p := &Prober{o: o}
	if p.o.dialTCP == nil {
		p.o.dialTCP = p.realDialTCP
	}
	if p.o.exchangeUDP == nil {
		p.o.exchangeUDP = p.realExchangeUDP
	}
	if p.o.resolve == nil {
		p.o.resolve = func(ip netip.Addr, port int, _ bool) netip.AddrPort {
			return netip.AddrPortFrom(ip, uint16(port)) //nolint:gosec // porta validada no catálogo
		}
	}
	return p, nil
}

// Catalog devolve o catálogo em uso.
func (p *Prober) Catalog() *Catalog { return p.o.Catalog }

// estados de uma sondagem TCP
type tcpState int

const (
	tcpOpen tcpState = iota
	tcpClosed
	tcpFiltered
)

type udpRun struct {
	svc     *UDPService
	replied bool
}

type job struct {
	target int // índice em Request.Targets
	port   int
	udp    *UDPService
}

// Probe roda a sondagem. Erros de rede de um aparelho não abortam os demais;
// erro só volta se nada pôde ser feito.
func (p *Prober) Probe(ctx context.Context, req Request) (*proto.ProbeResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	res := &proto.ProbeResult{
		ProbeID:   req.ProbeID,
		StartedAt: p.o.Now().UnixMilli(),
		Catalog:   p.o.Catalog.Version,
		Mode:      cmp.Or(req.Mode, proto.ProbeModeQuick),
		TCPPorts:  []int{},
		UDPPorts:  []int{},
		Targets:   make([]proto.ProbeTarget, len(req.Targets)),
	}
	tcpPorts, udpSvcs := p.plan(req, res)
	for i, ip := range req.Targets {
		res.Targets[i] = proto.ProbeTarget{IP: ip.String(), TCPOpen: []int{}}
	}

	// Ordem "porta por porta": todas as portas TCP e depois os serviços UDP,
	// cada um em todos os aparelhos antes do próximo.
	jobs := make([]job, 0, len(req.Targets)*(len(tcpPorts)+len(udpSvcs)))
	for _, port := range tcpPorts {
		for t := range req.Targets {
			jobs = append(jobs, job{target: t, port: port})
		}
	}
	for i := range udpSvcs {
		for t := range req.Targets {
			jobs = append(jobs, job{target: t, port: udpSvcs[i].Port, udp: &udpSvcs[i]})
		}
	}

	limit := p.o.MaxProbe
	if req.Mode == proto.ProbeModeDeep {
		limit = p.o.MaxProbeDeep
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	perDevice := cmp.Or(max(req.PerDevice, 0), DefaultPerDevice)
	devSem := make([]chan struct{}, len(req.Targets))
	for i := range devSem {
		devSem[i] = make(chan struct{}, perDevice)
	}
	global := make(chan struct{}, p.o.MaxInFlight)

	var (
		mu        sync.Mutex
		done      int
		open      int
		lastNote  = p.o.Now()
		wg        sync.WaitGroup
		stateErrs int
		// udpRuns guarda as sondagens UDP concluídas; a regra das 2 falhas só
		// é aplicada no fim, quando já se sabe se o aparelho deu sinal de vida.
		udpRuns = make([][]udpRun, len(req.Targets))
	)
	// progress é chamada com mu travado e devolve o aviso a mandar depois de
	// destravar, para um envio lento não segurar os demais workers.
	progress := func(force bool) func() {
		if req.Progress == nil {
			return func() {}
		}
		now := p.o.Now()
		if !force && now.Sub(lastNote) < p.o.ProgressEvery {
			return func() {}
		}
		lastNote = now
		pp := proto.ProbeProgress{ProbeID: req.ProbeID, CmdID: req.CmdID, Done: done, Total: len(jobs), Open: open}
		return func() { req.Progress(pp) }
	}
	progress(true)()

	dispatched := 0
dispatch:
	for _, j := range jobs {
		select {
		case devSem[j.target] <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}
		select {
		case global <- struct{}{}:
		case <-ctx.Done():
			<-devSem[j.target]
			break dispatch
		}
		dispatched++
		wg.Go(func() {
			defer func() { <-global; <-devSem[j.target] }()
			ip := req.Targets[j.target]
			if j.udp == nil {
				st := p.probeTCP(ctx, ip, j.port)
				if ctx.Err() != nil {
					return // interrompida: o resultado desta porta não vale
				}
				mu.Lock()
				t := &res.Targets[j.target]
				switch st {
				case tcpOpen:
					t.TCPOpen = append(t.TCPOpen, j.port)
					open++
				case tcpClosed:
					t.TCPClosed++
				default:
					t.TCPFiltered++
				}
				done++
				send := progress(false)
				mu.Unlock()
				send()
				return
			}
			build := func(local netip.AddrPort) ([][]byte, error) {
				return j.udp.Render(PayloadVars{Target: ip, Local: local, Rand: p.o.Rand})
			}
			replied, err := p.o.exchangeUDP(ctx, p.o.resolve(ip, j.port, true), build)
			if err != nil && ctx.Err() != nil {
				return // interrompida: sem resposta não conta como falha
			}
			if err != nil {
				p.o.Logger.Debug("sondagem UDP falhou", "ip", ip, "port", j.port, "err", err)
			}
			mu.Lock()
			udpRuns[j.target] = append(udpRuns[j.target], udpRun{svc: j.udp, replied: replied})
			if replied {
				open++
			}
			done++
			send := progress(false)
			mu.Unlock()
			send()
		})
	}
	wg.Wait()

	// Regra das 2 falhas, como no original (Inventory.RecordPortRun): aparelho
	// que não respondeu a nada na rodada (nenhuma TCP aberta ou recusada, nenhum
	// UDP) estava dormindo ou fora: é ignorado, sem contar falha.
	macs := p.arpTable()
	for i, ip := range req.Targets {
		t := &res.Targets[i]
		t.Responsive = len(t.TCPOpen) > 0 || t.TCPClosed > 0 ||
			slices.ContainsFunc(udpRuns[i], func(r udpRun) bool { return r.replied })
		if !t.Responsive {
			continue
		}
		dev := DeviceKey(ip, macs[ip])
		for _, r := range udpRuns[i] {
			u, keep, err := p.applyUDPRule(dev, *r.svc, r.replied)
			if err != nil {
				stateErrs++
			}
			if keep {
				t.UDP = append(t.UDP, u)
			}
		}
	}

	for i := range res.Targets {
		slices.Sort(res.Targets[i].TCPOpen)
		slices.SortFunc(res.Targets[i].UDP, func(a, b proto.ProbeUDP) int { return a.Port - b.Port })
	}
	if dispatched < len(jobs) || ctx.Err() != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("sondagem interrompida (%v): %d de %d sondagens concluídas",
			context.Cause(ctx), done, len(jobs)))
	}
	if stateErrs > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d falhas ao gravar o estado UDP local", stateErrs))
	}
	progress(true)()
	res.FinishedAt = p.o.Now().UnixMilli()
	return res, nil
}

// plan aplica o subconjunto pedido, o catálogo e o allowed_ports.
func (p *Prober) plan(req Request, res *proto.ProbeResult) ([]int, []UDPService) {
	c := p.o.Catalog
	allowed := func(port int) bool { return req.AllowedPorts == nil || req.AllowedPorts[port] }

	var tcp []int
	if len(req.TCPPorts) == 0 && len(req.UDPPorts) == 0 {
		tcp = c.TCPFor(req.Mode)
	} else {
		for _, port := range req.TCPPorts {
			if _, ok := c.tcp(port); !ok {
				res.Skipped = append(res.Skipped, fmt.Sprintf("tcp/%d: fora do catálogo", port))
				continue
			}
			tcp = append(tcp, port)
		}
	}
	var udp []UDPService
	if len(req.TCPPorts) == 0 && len(req.UDPPorts) == 0 {
		udp = c.UDPFor(req.Mode)
	} else {
		for _, port := range req.UDPPorts {
			u, ok := c.udp(port)
			if !ok {
				res.Skipped = append(res.Skipped, fmt.Sprintf("udp/%d: fora do catálogo", port))
				continue
			}
			udp = append(udp, u)
		}
	}

	seenTCP, seenUDP := map[int]bool{}, map[int]bool{}
	tcp = slices.DeleteFunc(tcp, func(port int) bool {
		if seenTCP[port] {
			return true
		}
		seenTCP[port] = true
		if !allowed(port) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("tcp/%d: fora de allowed_ports", port))
			return true
		}
		return false
	})
	udp = slices.DeleteFunc(udp, func(u UDPService) bool {
		if seenUDP[u.Port] {
			return true
		}
		seenUDP[u.Port] = true
		if !allowed(u.Port) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("udp/%d: fora de allowed_ports", u.Port))
			return true
		}
		return false
	})
	res.TCPPorts = append(res.TCPPorts, tcp...)
	for _, u := range udp {
		res.UDPPorts = append(res.UDPPorts, u.Port)
	}
	return tcp, udp
}

// applyUDPRule aplica a regra das 2 falhas e devolve o estado a reportar.
// keep=false: serviço que nunca respondeu (não aparece no resultado).
// Só é chamada para aparelhos que deram sinal de vida na rodada.
func (p *Prober) applyUDPRule(dev string, svc UDPService, replied bool) (proto.ProbeUDP, bool, error) {
	now := p.o.Now().UnixMilli()
	u := proto.ProbeUDP{Port: svc.Port, Service: svc.Service}
	if replied {
		u.State, u.LastResponseAt = proto.UDPOpen, now
		return u, true, p.o.State.SaveUDP(dev, svc.Port, UDPMemo{LastResponseMS: now})
	}
	memo, known, err := p.o.State.LoadUDP(dev, svc.Port)
	if err != nil || !known {
		return u, false, err
	}
	memo.Misses++
	u.Misses, u.LastResponseAt = memo.Misses, memo.LastResponseMS
	if memo.Misses < UDPMissesToStop {
		// 1 falha isolada: ainda conta como aberto.
		u.State = proto.UDPOpen
		return u, true, p.o.State.SaveUDP(dev, svc.Port, memo)
	}
	// 2ª falha seguida: reporta uma vez e esquece. Se voltar a responder,
	// aparece de novo como aberto.
	u.State = proto.UDPStoppedResponding
	return u, true, p.o.State.DeleteUDP(dev, svc.Port)
}

func (p *Prober) arpTable() map[netip.Addr]string {
	if p.o.ARPTable == nil {
		return nil
	}
	m, err := p.o.ARPTable()
	if err != nil {
		p.o.Logger.Warn("tabela ARP indisponível; estado UDP fica por IP", "err", err)
		return nil
	}
	return m
}

func (p *Prober) probeTCP(ctx context.Context, ip netip.Addr, port int) tcpState {
	conn, err := p.o.dialTCP(ctx, p.o.resolve(ip, port, false))
	if err == nil {
		_ = conn.Close()
		return tcpOpen
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return tcpClosed
	}
	return tcpFiltered
}

func (p *Prober) realDialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: p.o.TCPTimeout}
	return d.DialContext(ctx, "tcp4", addr.String())
}

// realExchangeUDP manda os payloads de uma porta efêmera e espera qualquer
// datagrama vindo do IP do aparelho (alguns respondem de outra porta, como
// SSDP e WS-Discovery). O socket não é "connected" justamente por isso.
// Os payloads são montados uma vez e repetidos iguais no reenvio.
func (p *Prober) realExchangeUDP(ctx context.Context, addr netip.AddrPort, build buildFunc) (bool, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return false, err
	}
	conn := pc.(*net.UDPConn)
	defer func() { _ = conn.Close() }()
	payloads, err := build(localAddrFor(conn, addr))
	if err != nil {
		return false, err
	}
	send := func() error {
		for _, b := range payloads {
			if _, err := conn.WriteToUDPAddrPort(b, addr); err != nil {
				return err
			}
		}
		return nil
	}
	start := time.Now()
	deadline := start.Add(p.o.UDPTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	resendAt := start.Add(p.o.UDPResend)
	resent := !resendAt.Before(deadline) // sem tempo para reenviar
	if err := conn.SetReadDeadline(deadline); err != nil {
		return false, err
	}
	if !resent {
		if err := conn.SetReadDeadline(resendAt); err != nil {
			return false, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if err := send(); err != nil {
		return false, err
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() || ctx.Err() != nil {
				return false, err
			}
			if resent {
				return false, nil
			}
			// 1º prazo sem resposta: reenvia uma vez e espera até o fim.
			resent = true
			if err := conn.SetReadDeadline(deadline); err != nil {
				return false, err
			}
			if err := send(); err != nil {
				return false, err
			}
			continue
		}
		if n > 0 && from.Addr().Unmap() == addr.Addr().Unmap() {
			return true, nil
		}
	}
}

// localAddrFor devolve o IP local na rota até o aparelho e a porta do socket.
// O IP vem de um socket UDP "connected" descartável: connect() em UDP só
// consulta a rota, não manda nada pela rede.
func localAddrFor(conn *net.UDPConn, to netip.AddrPort) netip.AddrPort {
	port := uint16(0)
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(la.Port) //nolint:gosec // porta de socket
	}
	ip := netip.IPv4Unspecified()
	if rc, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to)); err == nil {
		if la, ok := rc.LocalAddr().(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(la.IP); ok {
				ip = a.Unmap()
			}
		}
		_ = rc.Close()
	}
	return netip.AddrPortFrom(ip, port)
}
