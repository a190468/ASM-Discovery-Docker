// Package commands executa os comandos já aprovados pelo guard.
//
// PING responde pong. RUN_SCAN chama o Scanner (Discovery Collector) e devolve
// um SCAN_RESULT. PROBE_PORTS chama o Prober (Controlled Port Prober), manda
// PROBE_PROGRESS pelo caminho efêmero e devolve um PROBE_RESULT. ROUTER_CHECK chama o
// router.Checker e devolve um ROUTER_RESULT. RISK_CHECK chama o risk.Checker e
// devolve um RISK_RESULT. EXEC_ACTIVE_CHECK chama o active.Checker (uma
// verificação do Scan Ativo, já aprovada pelo guard) e devolve o resultado limpo.
package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/agent/internal/isolation"
	"github.com/a190468/asm-discovery-docker/agent/internal/prober"
	"github.com/a190468/asm-discovery-docker/agent/internal/router"
	"github.com/a190468/asm-discovery-docker/proto"
)

// Scanner executa uma varredura de descoberta (discovery.Collector).
type Scanner interface {
	Scan(ctx context.Context, scanID string, cidrs []string) (*proto.ScanResult, error)
}

// Prober executa uma sondagem de portas (prober.Prober).
type Prober interface {
	Probe(ctx context.Context, req prober.Request) (*proto.ProbeResult, error)
}

// RouterChecker executa a verificação do roteador (router.Checker).
type RouterChecker interface {
	Check(ctx context.Context, req router.Request) *proto.RouterResult
}

// RiskRunner executa as checagens do Centro de Riscos (risk.Checker).
type RiskRunner interface {
	Run(ctx context.Context, tasks []proto.RiskTask) []proto.RiskTaskResult
}

// IsolationRunner executa o teste de isolamento (isolation.Tester).
type IsolationRunner interface {
	Run(ctx context.Context, req isolation.Request) *proto.IsolationResult
}

// ActiveRunner executa uma verificação do Scan Ativo (active.Checker).
type ActiveRunner interface {
	Run(ctx context.Context, c proto.ActiveCheck) *proto.ActiveCheckResult
}

// PublicIPFunc consulta o IP público (router.Checker.PublicIP).
type PublicIPFunc func(ctx context.Context) proto.PublicIPInfo

// Runner implementa transport.Executor.
type Runner struct {
	Now func() time.Time
	// Scanner nil = RUN_SCAN devolve um resultado stub (usado em testes de transporte).
	Scanner Scanner
	// AuthChecked vai no SCAN_RESULT: o agente só varre rede autorizada.
	AuthChecked bool
	// Prober nil = PROBE_PORTS devolve um resultado stub.
	Prober Prober
	// Policy devolve a política efetiva (limites por aparelho e allowed_ports).
	// nil = padrões do prober.
	Policy func() guard.Effective
	// Progress recebe o andamento de PROBE_PORTS (envio efêmero, sem buffer).
	Progress func(proto.ProbeProgress)
	// Router nil = ROUTER_CHECK devolve um resultado stub.
	Router RouterChecker
	// Risk nil = RISK_CHECK devolve um resultado stub. PublicIP consulta o IP
	// público quando o RISK_CHECK pede e a política local permite.
	Risk     RiskRunner
	PublicIP PublicIPFunc
	// Isolation nil = ISOLATION_TEST devolve erro de interface ausente.
	Isolation IsolationRunner
	// Active nil = EXEC_ACTIVE_CHECK devolve um resultado stub (sem tocar a rede).
	Active ActiveRunner
}

// Execute devolve o RESULT do comando, ou nil para POLICY.
func (s *Runner) Execute(ctx context.Context, cmdID string, cmd any) (*proto.Result, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var kind string
	var data any
	switch c := cmd.(type) {
	case *proto.Policy:
		return nil, nil
	case *proto.Ping:
		kind, data = proto.KindPong, map[string]any{"agent_time": now().UnixMilli()}
	case *proto.RunScan:
		kind = proto.KindScan
		if s.Scanner == nil {
			data = map[string]any{"scan_id": c.ScanID, "cidrs": c.CIDRs, "stub": true, "devices": []any{}}
			break
		}
		started := now().UnixMilli()
		res, err := s.Scanner.Scan(ctx, c.ScanID, c.CIDRs)
		if err != nil {
			// Falha total ainda gera SCAN_RESULT: o servidor precisa saber que a
			// varredura rodou e falhou, e não contar como "aparelhos ausentes".
			res = &proto.ScanResult{ScanID: c.ScanID, StartedAt: started, FinishedAt: now().UnixMilli(),
				CIDRs: c.CIDRs, Scopes: []proto.ScanScope{}, Warnings: []string{"varredura falhou: " + err.Error()}}
		}
		res.AuthChecked = s.AuthChecked
		data = res
	case *proto.ProbePorts:
		res, err := s.probe(ctx, cmdID, c, now)
		if err != nil {
			return nil, err
		}
		kind, data = proto.KindProbe, res
	case *proto.RouterCheck:
		kind, data = proto.KindRouter, s.router(ctx, c, now)
	case *proto.RiskCheck:
		kind, data = proto.KindRisk, s.risk(ctx, c, now)
	case *proto.IsolationTest:
		kind, data = proto.KindIsolation, s.isolation(ctx, c, now)
	case *proto.ActiveCheck:
		kind = proto.KindActiveCheck
		if s.Active == nil {
			data = map[string]any{"check": c.Check, "port": c.Port, "stub": true, "state": proto.ActiveError, "error": "sem executor"}
			break
		}
		data = s.Active.Run(ctx, *c)
	default:
		return nil, fmt.Errorf("comando sem executor: %T", cmd)
	}
	return s.result(cmdID, kind, data, now)
}

func (s *Runner) result(cmdID, kind string, data any, now func() time.Time) (*proto.Result, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return &proto.Result{
		ResultID:   proto.NewID("res"),
		CmdID:      cmdID,
		Kind:       kind,
		ObservedAt: now().UnixMilli(),
		Data:       raw,
	}, nil
}

func (s *Runner) probe(ctx context.Context, cmdID string, c *proto.ProbePorts, now func() time.Time) (*proto.ProbeResult, error) {
	started := now().UnixMilli()
	if s.Prober == nil {
		return &proto.ProbeResult{ProbeID: c.ProbeID, StartedAt: started, FinishedAt: started, Catalog: "stub",
			TCPPorts: []int{}, UDPPorts: []int{}, Targets: []proto.ProbeTarget{}, Warnings: []string{"stub"}}, nil
	}
	req := prober.Request{ProbeID: c.ProbeID, CmdID: cmdID, TCPPorts: c.TCPPorts, UDPPorts: c.UDPPorts, Mode: c.Mode, Progress: s.Progress}
	if s.Policy != nil {
		eff := s.Policy()
		req.AllowedPorts, req.PerDevice = eff.AllowedPorts, eff.MaxConcurrentConns
	}
	for _, t := range c.Targets {
		ip, err := netip.ParseAddr(t)
		if err != nil { // o guard já validou; defesa em profundidade
			return nil, fmt.Errorf("alvo inválido %q", t)
		}
		req.Targets = append(req.Targets, ip.Unmap())
	}
	res, err := s.Prober.Probe(ctx, req)
	if err != nil {
		// Falha total ainda gera PROBE_RESULT, com o motivo em warnings.
		res = &proto.ProbeResult{ProbeID: c.ProbeID, StartedAt: started, FinishedAt: now().UnixMilli(),
			TCPPorts: []int{}, UDPPorts: []int{}, Targets: []proto.ProbeTarget{},
			Warnings: []string{"sondagem falhou: " + err.Error()}}
	}
	return res, nil
}

// routerTimeout limita a verificação do roteador (SSDP 3 s, descrição 6 s,
// até 66 consultas SOAP de 4 s no pior caso).
const routerTimeout = 2 * time.Minute

func (s *Runner) router(ctx context.Context, c *proto.RouterCheck, now func() time.Time) *proto.RouterResult {
	gw, err := netip.ParseAddr(c.GatewayIP)
	if s.Router == nil || err != nil {
		started := now().UnixMilli()
		return &proto.RouterResult{CheckID: c.CheckID, StartedAt: started, FinishedAt: started, GatewayIP: c.GatewayIP,
			UPnP: proto.UPnPSkipped, Maps: []proto.UPnPMapping{}, Notes: []string{"stub"}}
	}
	req := router.Request{CheckID: c.CheckID, Gateway: gw.Unmap(), PublicIP: c.PublicIP}
	if s.Policy != nil {
		eff := s.Policy()
		req.InternetAllowed, req.PortAllowed = eff.InternetLookupEnabled, eff.PortAllowed
	}
	ctx, cancel := context.WithTimeout(ctx, routerTimeout)
	defer cancel()
	return s.Router.Check(ctx, req)
}

// riskTimeout limita o RISK_CHECK inteiro.
const riskTimeout = 15 * time.Minute

func (s *Runner) risk(ctx context.Context, c *proto.RiskCheck, now func() time.Time) *proto.RiskResult {
	res := &proto.RiskResult{CheckID: c.CheckID, StartedAt: now().UnixMilli(), Tasks: []proto.RiskTaskResult{}}
	var eff guard.Effective
	if s.Policy != nil {
		eff = s.Policy()
	}
	var tasks []proto.RiskTask
	for _, t := range c.Tasks {
		if s.Policy != nil && !eff.PortAllowed(t.Port) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s %s/%d: fora de allowed_ports", t.IP, t.Check, t.Port))
			continue
		}
		tasks = append(tasks, t)
	}
	ctx, cancel := context.WithTimeout(ctx, riskTimeout)
	defer cancel()
	pub := make(chan proto.PublicIPInfo, 1)
	switch {
	case !c.PublicIP:
		pub <- proto.PublicIPInfo{Status: proto.PublicIPNotRequested}
	case !eff.InternetLookupEnabled || s.PublicIP == nil:
		pub <- proto.PublicIPInfo{Status: proto.PublicIPDisabled}
	default:
		go func() { pub <- s.PublicIP(ctx) }()
	}
	if s.Risk == nil {
		res.Skipped = append(res.Skipped, "stub")
	} else if len(tasks) > 0 {
		res.Tasks = s.Risk.Run(ctx, tasks)
	}
	p := <-pub
	res.PublicIP = &p
	res.FinishedAt = now().UnixMilli()
	return res
}

// isolationTimeout limita o ISOLATION_TEST (o teste real leva segundos).
const isolationTimeout = 2 * time.Minute

func (s *Runner) isolation(ctx context.Context, c *proto.IsolationTest, now func() time.Time) *proto.IsolationResult {
	var eff guard.Effective
	if s.Policy != nil {
		eff = s.Policy()
	}
	if s.Isolation == nil {
		t := now().UnixMilli()
		return &proto.IsolationResult{TestID: c.TestID, DetectOnly: c.DetectOnly, StartedAt: t, FinishedAt: t,
			Error: proto.IsolationNoInterface, Detail: "stub"}
	}
	ctx, cancel := context.WithTimeout(ctx, isolationTimeout)
	defer cancel()
	return s.Isolation.Run(ctx, isolation.Request{Test: *c, Interfaces: eff.GuestInterfaces, PortAllowed: eff.PortAllowed})
}
