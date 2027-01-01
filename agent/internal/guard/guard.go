// Package guard é a fronteira de confiança local do agente (ARCHITECTURE.md §6.2).
//
// Todo comando do servidor passa por Check antes de executar: assinatura Ed25519
// com a chave de comando (separada da chave TLS), destinatário, validade, nonce
// contra replay, versão do protocolo e, por fim, a política local (allowlist,
// limites e kill-switch do Scan Ativo), que o servidor não consegue ampliar.
package guard

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// DefaultClockSkew é a tolerância de relógio entre agente e servidor.
const DefaultClockSkew = 60 * time.Second

// maxNonces limita a memória do cache de replay. Só entram nonces de comandos
// com assinatura válida, então o limite só é atingido por um servidor legítimo
// mandando comandos demais; nesse caso o comando é recusado.
const maxNonces = 100_000

var errKillSwitch = errors.New("scan ativo desligado na política local (kill-switch)")

// Rejection é a recusa de um comando, com o código que vai no CMD_ACK.
type Rejection struct {
	Code   string
	Reason string
}

func (r *Rejection) Error() string { return r.Code + ": " + r.Reason }

func reject(code, format string, args ...any) *Rejection {
	return &Rejection{Code: code, Reason: fmt.Sprintf(format, args...)}
}

// Options configura o Guard.
type Options struct {
	// Keys são as chaves públicas de comando confiáveis, por KID.
	Keys    map[string]ed25519.PublicKey
	AgentID string
	Local   Effective
	// ClockSkew padrão: DefaultClockSkew.
	ClockSkew time.Duration
	// Now padrão: time.Now.
	Now func() time.Time
	// HostAddrs lista os endereços do host para um RUN_SCAN sem alvos.
	// Padrão: HostAddrs.
	HostAddrs func() ([]netip.Prefix, error)
	// Gate confere se alguém autorizou varrer a rede onde cada alvo está.
	// nil = sem conferência (testes de protocolo).
	Gate Gate
	// OnPolicy recebe cada POLICY aceita antes de o próximo comando ser
	// conferido: um RUN_SCAN logo atrás já vale com a autorização nova.
	OnPolicy func(*proto.Policy)
}

// Gate separa os alvos em redes autorizadas dos demais (scanauth.Gate).
type Gate interface {
	// Filter devolve só os alvos (IPs ou CIDRs) em rede autorizada.
	Filter(targets []string) []string
}

// Guard valida comandos. É seguro para uso concorrente.
type Guard struct {
	keys    map[string]ed25519.PublicKey
	agentID string
	skew    time.Duration
	now     func() time.Time
	// started barra comandos emitidos antes deste processo subir, para que um
	// comando capturado não possa ser reaplicado logo após um reinício (o cache
	// de nonces fica só em memória).
	started time.Time

	mu        sync.Mutex
	proto     int
	nonces    map[string]int64 // nonce → exp (ms)
	local     Effective
	effective Effective
	hostAddrs func() ([]netip.Prefix, error)
	gate      Gate
	onPolicy  func(*proto.Policy)
}

// New cria um Guard. Até SetProto ser chamado, todo comando é recusado.
func New(o Options) (*Guard, error) {
	if len(o.Keys) == 0 {
		return nil, errors.New("nenhuma chave de comando confiável")
	}
	if o.AgentID == "" {
		return nil, errors.New("agent_id vazio")
	}
	if o.ClockSkew <= 0 {
		o.ClockSkew = DefaultClockSkew
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.HostAddrs == nil {
		o.HostAddrs = HostAddrs
	}
	return &Guard{
		hostAddrs: o.HostAddrs,
		gate:      o.Gate,
		onPolicy:  o.OnPolicy,
		keys:      o.Keys,
		agentID:   o.AgentID,
		skew:      o.ClockSkew,
		now:       o.Now,
		started:   o.Now(),
		nonces:    map[string]int64{},
		local:     o.Local,
		effective: o.Local,
	}, nil
}

// SetProto registra a versão negociada no HELLO_ACK da sessão atual.
func (g *Guard) SetProto(v int) {
	g.mu.Lock()
	g.proto = v
	g.mu.Unlock()
}

// Effective devolve a política em vigor.
func (g *Guard) Effective() Effective {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effective
}

// Check valida um comando e devolve o payload decodificado (*proto.Policy,
// *proto.Ping, *proto.RunScan, *proto.ActiveCheck, *proto.ProbePorts, *proto.RouterCheck, *proto.RiskCheck ou *proto.IsolationTest). Em caso de recusa, o
// erro é sempre *Rejection. Um POLICY aceito já passa a valer ao retornar.
func (g *Guard) Check(e *proto.Envelope) (any, error) {
	if !proto.IsCommand(e.Type) {
		return nil, reject(proto.RejectUnknownType, "tipo %q não é um comando conhecido", e.Type)
	}
	switch err := proto.Verify(g.keys, e); {
	case errors.Is(err, proto.ErrUnsigned):
		return nil, reject(proto.RejectUnsigned, "comando sem assinatura")
	case errors.Is(err, proto.ErrUnknownKey):
		return nil, reject(proto.RejectUnknownKey, "chave de comando %q não é confiável", e.KID)
	case err != nil:
		return nil, reject(proto.RejectBadSignature, "assinatura não confere")
	}

	// A partir daqui o comando veio, de fato, de quem tem a chave de comando.
	cmd, err := g.check(e)
	if err != nil {
		return nil, err
	}
	// Fora do lock: reconhecer a rede pode levar um instante (ARP ao gateway).
	return g.checkNetwork(cmd)
}

// checkNetwork tira do comando os alvos em rede sem autorização e recusa o
// comando se não sobrar nenhum.
func (g *Guard) checkNetwork(cmd any) (any, error) {
	if p, ok := cmd.(*proto.Policy); ok && g.onPolicy != nil {
		g.onPolicy(p)
	}
	if g.gate == nil {
		return cmd, nil
	}
	denied := reject(proto.RejectNotAuthorized, "a varredura desta rede ainda não foi autorizada")
	one := func(ip string) bool { return len(g.gate.Filter([]string{ip})) == 1 }
	switch c := cmd.(type) {
	case *proto.RunScan:
		if c.CIDRs = g.gate.Filter(c.CIDRs); len(c.CIDRs) == 0 {
			return nil, denied
		}
	case *proto.ProbePorts:
		if c.Targets = g.gate.Filter(c.Targets); len(c.Targets) == 0 {
			return nil, denied
		}
	case *proto.ActiveCheck:
		if !one(c.Target) {
			return nil, denied
		}
	case *proto.RouterCheck:
		if !one(c.GatewayIP) {
			return nil, denied
		}
	case *proto.RiskCheck:
		ips := make([]string, 0, len(c.Tasks))
		for _, t := range c.Tasks {
			ips = append(ips, t.IP)
		}
		ok := g.gate.Filter(ips)
		had := len(c.Tasks) > 0
		c.Tasks = slices.DeleteFunc(c.Tasks, func(t proto.RiskTask) bool { return !slices.Contains(ok, t.IP) })
		if had && len(c.Tasks) == 0 {
			return nil, denied
		}
	case *proto.IsolationTest:
		ips := make([]string, 0, len(c.Targets))
		for _, t := range c.Targets {
			ips = append(ips, t.IP)
		}
		ok := g.gate.Filter(ips)
		had := len(c.Targets) > 0
		c.Targets = slices.DeleteFunc(c.Targets, func(t proto.IsolationTarget) bool { return !slices.Contains(ok, t.IP) })
		if had && len(c.Targets) == 0 {
			return nil, denied
		}
	}
	return cmd, nil
}

func (g *Guard) check(e *proto.Envelope) (any, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if e.Proto != g.proto {
		return nil, reject(proto.RejectProtoMismatch, "comando no protocolo v%d, sessão em v%d", e.Proto, g.proto)
	}
	if e.To != g.agentID {
		return nil, reject(proto.RejectWrongAgent, "comando destinado a %q", e.To)
	}
	if e.Nonce == "" || e.Exp == 0 {
		return nil, reject(proto.RejectBadPayload, "comando sem nonce ou exp")
	}
	now := g.now()
	skew := g.skew.Milliseconds()
	switch {
	case e.Exp-e.TS > proto.MaxCommandTTL.Milliseconds() || e.Exp < e.TS:
		return nil, reject(proto.RejectTTLTooLong, "validade de %d ms fora de (0, %s]", e.Exp-e.TS, proto.MaxCommandTTL)
	case now.UnixMilli() > e.Exp+skew:
		return nil, reject(proto.RejectExpired, "comando expirou em %s", time.UnixMilli(e.Exp).UTC().Format(time.RFC3339))
	case e.TS > now.UnixMilli()+skew:
		return nil, reject(proto.RejectNotYetValid, "comando emitido no futuro (%s)", time.UnixMilli(e.TS).UTC().Format(time.RFC3339))
	case e.TS < g.started.UnixMilli()-skew:
		return nil, reject(proto.RejectExpired, "comando emitido antes do início do agente")
	}
	g.pruneNonces(now.UnixMilli())
	if _, seen := g.nonces[e.Nonce]; seen {
		return nil, reject(proto.RejectReplay, "nonce %q já usado", e.Nonce)
	}
	if len(g.nonces) >= maxNonces {
		return nil, reject(proto.RejectReplay, "cache de nonces cheio")
	}
	g.nonces[e.Nonce] = e.Exp

	return g.authorize(e)
}

func (g *Guard) authorize(e *proto.Envelope) (any, error) {
	switch e.Type {
	case proto.TypePing:
		return &proto.Ping{}, nil
	case proto.TypePolicy:
		var p proto.Policy
		if err := e.DecodePayload(&p); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		eff, err := g.local.Intersect(p)
		if err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		g.effective = eff
		return &p, nil
	case proto.TypeRunScan:
		var r proto.RunScan
		if err := e.DecodePayload(&r); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		// Sem alvos ("Varrer agora" na primeira vez): o agente escolhe as
		// sub-redes das próprias interfaces que a política permite.
		if len(r.CIDRs) == 0 {
			addrs, err := g.hostAddrs()
			if err != nil {
				return nil, reject(proto.RejectPolicyDenied, "listar interfaces: %v", err)
			}
			r.CIDRs = g.effective.DefaultTargets(addrs)
		}
		if err := g.effective.CheckTargets(r.CIDRs); err != nil {
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &r, nil
	case proto.TypeExecActiveCheck:
		var c proto.ActiveCheck
		if err := e.DecodePayload(&c); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		if err := g.effective.CheckActive(c); err != nil {
			if errors.Is(err, errKillSwitch) {
				return nil, reject(proto.RejectKillSwitch, "%v", err)
			}
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &c, nil
	case proto.TypeProbePorts:
		var pp proto.ProbePorts
		if err := e.DecodePayload(&pp); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		if err := g.effective.CheckProbe(pp); err != nil {
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &pp, nil
	case proto.TypeRouterCheck:
		var rc proto.RouterCheck
		if err := e.DecodePayload(&rc); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		if err := g.effective.CheckRouter(rc); err != nil {
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &rc, nil
	case proto.TypeRiskCheck:
		var rk proto.RiskCheck
		if err := e.DecodePayload(&rk); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		if err := g.effective.CheckRisk(rk); err != nil {
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &rk, nil
	case proto.TypeIsolationTest:
		var it proto.IsolationTest
		if err := e.DecodePayload(&it); err != nil {
			return nil, reject(proto.RejectBadPayload, "%v", err)
		}
		if err := g.effective.CheckIsolation(it); err != nil {
			return nil, reject(proto.RejectPolicyDenied, "%v", err)
		}
		return &it, nil
	}
	return nil, reject(proto.RejectUnknownType, "tipo %q sem tratamento", e.Type)
}

func (g *Guard) pruneNonces(nowMS int64) {
	cut := nowMS - g.skew.Milliseconds()
	for n, exp := range g.nonces {
		if exp < cut {
			delete(g.nonces, n)
		}
	}
}
