package control

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// ProbeMaxAge: aparelho online sem sondagem de portas há mais que isto entra
// na sondagem que segue o "Varrer agora" (a sondagem diária do original).
const ProbeMaxAge = 24 * time.Hour

// freshScan: varredura automática mais velha que isto (veio do buffer) não
// dispara sondagem de portas.
const freshScan = 15 * time.Minute

// pendingTTL é por quanto tempo uma varredura pedida pela UI espera o resultado.
const pendingTTL = 30 * time.Minute

// Sender é a parte do hub de agentes usada aqui.
type Sender interface {
	Send(ctx context.Context, agentID, typ string, payload any) (string, error)
	List() []agents.AgentInfo
}

// Control implementa agents.Sink (repassando ao inventory.Engine e avisando a
// UI depois do commit) e o "Varrer agora".
type Control struct {
	engine *inventory.Engine
	broker *Broker
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	hub     Sender
	base    proto.Policy
	pending map[string]time.Time // scan_id pedido pela UI → quando
	probing map[string]time.Time // agent_id com sondagem de portas em andamento → prazo
	active  activeWaits          // Scan ativo: esperas por cmd_id

	inetURL    string       // InternetDB (vazio = InternetDBURL)
	inetClient *http.Client // nil = cliente padrão com timeout
}

// New cria o Control. O hub entra depois com SetHub (o hub precisa do Sink
// para ser criado).
func New(engine *inventory.Engine, broker *Broker, log *slog.Logger) *Control {
	if log == nil {
		log = slog.Default()
	}
	return &Control{engine: engine, broker: broker, log: log, now: time.Now, pending: map[string]time.Time{}, probing: map[string]time.Time{}}
}

// SetHub liga o hub de agentes.
func (c *Control) SetHub(h Sender) {
	c.mu.Lock()
	c.hub = h
	c.mu.Unlock()
}

func (c *Control) sender() Sender {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hub
}

// ErrNoAgent indica que nenhum agente da rede está conectado.
var ErrNoAgent = errors.New("nenhum agente conectado nesta rede")

// ScanRequest é uma varredura enviada a um agente.
type ScanRequest struct {
	AgentID string   `json:"agent_id"`
	ScanID  string   `json:"scan_id"`
	CIDRs   []string `json:"cidrs"`
}

// RunScan manda RUN_SCAN aos agentes conectados da rede ("Varrer agora"). A
// lista de sub-redes vai sempre vazia: o agente escolhe as das próprias
// interfaces, como na varredura automática. O servidor só conhece as que o
// agente já varreu, e uma antiga (o computador mudou de rede) faria o agente
// recusar a varredura inteira.
func (c *Control) RunScan(ctx context.Context, networkID string) ([]ScanRequest, error) {
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	connected := map[string]bool{}
	for _, a := range h.List() {
		if a.Connected {
			connected[a.ID] = true
		}
	}
	list, err := c.engine.ServingAgents(ctx, networkID)
	if err != nil {
		return nil, err
	}
	var out []ScanRequest
	waiting := false
	for _, a := range list {
		if !connected[a.ID] {
			continue
		}
		if ok, err := c.canScan(ctx, a.ID); err != nil {
			return nil, err
		} else if !ok {
			waiting = true
			continue
		}
		req := ScanRequest{AgentID: a.ID, ScanID: proto.NewID("scan"), CIDRs: []string{}}
		if _, err := h.Send(ctx, a.ID, proto.TypeRunScan, proto.RunScan{ScanID: req.ScanID, CIDRs: req.CIDRs}); err != nil {
			c.log.Warn("RUN_SCAN não enviado", "agent_id", a.ID, "err", err)
			continue
		}
		c.mu.Lock()
		c.pending[req.ScanID] = c.now()
		c.mu.Unlock()
		out = append(out, req)
		c.broker.Publish(Event{Type: EventScanStarted, NetworkID: networkID, AgentID: a.ID, ScanID: req.ScanID})
	}
	if len(out) == 0 {
		if waiting {
			return nil, ErrNotAuthorized
		}
		return nil, ErrNoAgent
	}
	return out, nil
}

// RouterRequest é uma verificação de roteador enviada a um agente.
type RouterRequest struct {
	AgentID   string `json:"agent_id"`
	RouterID  string `json:"router_id"`
	CheckID   string `json:"check_id"`
	GatewayIP string `json:"gateway_ip"`
	PublicIP  bool   `json:"public_ip"`
}

// ErrNoRouter indica que a rede não tem roteador com gateway conhecido (ainda
// não houve varredura) ou que routerID não é dela.
var ErrNoRouter = errors.New("nenhum roteador com gateway conhecido nesta rede")

// CheckRouter manda ROUTER_CHECK para cada roteador da rede (ou só routerID),
// pelo agente conectado que o varreu por último. publicIP pede a consulta do
// IP público; o agente só faz se a política local dele permitir.
func (c *Control) CheckRouter(ctx context.Context, networkID, routerID string, publicIP bool) ([]RouterRequest, error) {
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	targets, err := c.engine.RouterTargets(ctx, networkID, routerID)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, ErrNoRouter
	}
	connected := map[string]bool{}
	for _, a := range h.List() {
		if a.Connected {
			connected[a.ID] = true
		}
	}
	var out []RouterRequest
	for _, t := range targets {
		for _, agentID := range t.AgentIDs {
			if !connected[agentID] {
				continue
			}
			req := RouterRequest{AgentID: agentID, RouterID: t.RouterID, CheckID: proto.NewID("rtr"), GatewayIP: t.GatewayIP, PublicIP: publicIP}
			if _, err := h.Send(ctx, agentID, proto.TypeRouterCheck,
				proto.RouterCheck{CheckID: req.CheckID, GatewayIP: t.GatewayIP, PublicIP: publicIP}); err != nil {
				c.log.Warn("ROUTER_CHECK não enviado", "agent_id", agentID, "err", err)
				continue
			}
			out = append(out, req)
			c.broker.Publish(Event{Type: EventRouterStarted, NetworkID: networkID, AgentID: agentID, CheckID: req.CheckID,
				RouterID: t.RouterID})
			break
		}
	}
	if len(out) == 0 {
		return nil, ErrNoAgent
	}
	return out, nil
}

// takePending diz se scanID foi pedido pela UI (e esquece o pedido).
func (c *Control) takePending(scanID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for id, at := range c.pending {
		if now.Sub(at) > pendingTTL {
			delete(c.pending, id)
		}
	}
	_, ok := c.pending[scanID]
	delete(c.pending, scanID)
	return ok
}

// Ingest implementa agents.Sink: grava pelo Engine e, depois do commit, avisa
// a UI. Uma varredura pedida pela UI dispara a sondagem de portas dos
// aparelhos online sem sondagem nas últimas 24 h.
func (c *Control) Ingest(ctx context.Context, agentID string, r *proto.Result) (bool, error) {
	dup, err := c.engine.Ingest(ctx, agentID, r)
	if err != nil || dup {
		return dup, err
	}
	if r.Kind == proto.KindActiveCheck {
		c.activeResult(r)
		return false, nil
	}
	if r.Kind != proto.KindScan && r.Kind != proto.KindProbe && r.Kind != proto.KindRouter && r.Kind != proto.KindRisk &&
		r.Kind != proto.KindIsolation {
		return false, nil
	}
	nets, err := c.engine.AgentNetworks(ctx, agentID)
	if err != nil {
		c.log.Warn("rede do agente desconhecida; UI não avisada", "agent_id", agentID, "err", err)
		return false, nil
	}
	// Risco e isolamento são do local do agente; varredura, sondagem e roteador
	// avisam também os locais dos roteadores que ele enxerga (roteador movido).
	netID := nets[0]
	var ids struct {
		ScanID  string `json:"scan_id"`
		ProbeID string `json:"probe_id"`
		CheckID string `json:"check_id"`
		TestID  string `json:"test_id"`
	}
	_ = json.Unmarshal(r.Data, &ids)
	if r.Kind == proto.KindIsolation {
		c.broker.Publish(Event{Type: EventIsolationFinished, NetworkID: netID, AgentID: agentID, CheckID: ids.TestID})
		return false, nil
	}
	if r.Kind == proto.KindRisk {
		c.afterRisk(ctx, netID, agentID, r)
		return false, nil
	}
	if r.Kind == proto.KindRouter {
		c.publishAll(nets, Event{Type: EventRouterFinished, AgentID: agentID, CheckID: ids.CheckID})
		return false, nil
	}
	if r.Kind == proto.KindProbe {
		c.mu.Lock()
		delete(c.probing, agentID)
		c.mu.Unlock()
		c.publishAll(nets, Event{Type: EventProbeFinished, AgentID: agentID, ProbeID: ids.ProbeID})
		return false, nil
	}
	c.afterOldAgentScan(ctx, agentID)
	c.publishAll(nets, Event{Type: EventScanFinished, AgentID: agentID, ScanID: ids.ScanID})
	// Sondagem depois da varredura pedida pela UI e também da automática do
	// scheduler do agente (como a v0.8.5: aparelho novo ou com IP novo na hora,
	// rodada completa uma vez por dia). Rodada antiga que chega do buffer depois
	// de uma queda não dispara sondagem.
	pending := ids.ScanID != "" && c.takePending(ids.ScanID)
	fresh := c.now().Sub(time.UnixMilli(r.ObservedAt)) < freshScan
	if pending || fresh {
		// Fora da leitura do WebSocket do agente: o ACK deste resultado não
		// espera a sondagem ser enviada.
		go c.probeAfterScan(context.WithoutCancel(ctx), nets, agentID)
	}
	return false, nil
}

func (c *Control) probeAfterScan(ctx context.Context, nets []string, agentID string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	targets, err := c.engine.ProbeTargets(ctx, agentID, ProbeMaxAge)
	if err != nil {
		c.log.Error("alvos da sondagem de portas", "agent_id", agentID, "err", err)
		return
	}
	if len(targets) == 0 {
		return
	}
	h := c.sender()
	if h == nil {
		return
	}
	if c.isProbing(agentID) {
		return
	}
	probeID := proto.NewID("probe")
	if _, err := h.Send(ctx, agentID, proto.TypeProbePorts, proto.ProbePorts{ProbeID: probeID, Targets: targets}); err != nil {
		c.log.Warn("PROBE_PORTS não enviado", "agent_id", agentID, "err", err)
		return
	}
	c.markProbing(agentID, proto.ProbeModeQuick)
	c.log.Info("sondagem de portas pedida após varredura", "agent_id", agentID, "probe_id", probeID, "targets", len(targets))
	c.publishAll(nets, Event{Type: EventProbeStarted, AgentID: agentID, ProbeID: probeID, Total: len(targets)})
}

// publishAll manda o mesmo aviso a cada local da lista.
func (c *Control) publishAll(nets []string, ev Event) {
	for _, n := range nets {
		ev.NetworkID = n
		c.broker.Publish(ev)
	}
}

// probeTTL: sem resultado depois disto, a sondagem é dada como perdida (o
// agente caiu no meio) e uma nova pode ser pedida. O Profundo tem teto de
// 45 min no agente (prober.DefaultMaxProbeDeep).
const (
	probeTTL     = 15 * time.Minute
	probeTTLDeep = 50 * time.Minute
)

func (c *Control) isProbing(agentID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline, ok := c.probing[agentID]
	return ok && c.now().Before(deadline)
}

func (c *Control) markProbing(agentID, mode string) {
	ttl := probeTTL
	if mode == proto.ProbeModeDeep {
		ttl = probeTTLDeep
	}
	c.mu.Lock()
	c.probing[agentID] = c.now().Add(ttl)
	c.mu.Unlock()
}

// ErrNoTargets indica que não há aparelho online para sondar (nenhuma
// varredura ainda, ou o aparelho escolhido está offline).
var ErrNoTargets = errors.New("nenhum aparelho online para sondar")

// ErrProbeRunning indica que já há sondagem de portas em andamento.
var ErrProbeRunning = errors.New("sondagem de portas já em andamento")

// ErrBadProbeMode indica um modo de sondagem desconhecido.
var ErrBadProbeMode = errors.New("modo de sondagem desconhecido")

// ProbeRequest é uma sondagem de portas enviada a um agente.
type ProbeRequest struct {
	AgentID string `json:"agent_id"`
	ProbeID string `json:"probe_id"`
	Targets int    `json:"targets"`
	Mode    string `json:"mode"`
}

// ProbeNow é o "Sondar portas" da tela: manda PROBE_PORTS aos agentes
// conectados da rede com todos os aparelhos online (deviceID vazio) ou só
// deviceID, no modo mode (proto.ProbeMode*; vazio = Rápido). Não olha a
// idade da última sondagem.
func (c *Control) ProbeNow(ctx context.Context, networkID, deviceID, mode string) ([]ProbeRequest, error) {
	mode = cmp.Or(mode, proto.ProbeModeQuick)
	if !proto.ValidProbeMode(mode) {
		return nil, ErrBadProbeMode
	}
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	connected := map[string]bool{}
	for _, a := range h.List() {
		if a.Connected {
			connected[a.ID] = true
		}
	}
	list, err := c.engine.ServingAgents(ctx, networkID)
	if err != nil {
		return nil, err
	}
	type job struct {
		agentID string
		targets []string
	}
	var jobs []job
	anyAgent, running := false, false
	for _, a := range list {
		if !connected[a.ID] {
			continue
		}
		anyAgent = true
		targets, err := c.engine.ManualProbeTargets(ctx, a.ID, networkID, deviceID)
		if err != nil {
			return nil, err
		}
		if len(targets) == 0 {
			continue
		}
		if c.isProbing(a.ID) {
			running = true
			continue
		}
		jobs = append(jobs, job{a.ID, targets})
	}
	switch {
	case !anyAgent:
		return nil, ErrNoAgent
	case len(jobs) == 0 && running:
		return nil, ErrProbeRunning
	case len(jobs) == 0:
		return nil, ErrNoTargets
	}
	var out []ProbeRequest
	for _, j := range jobs {
		probeID := proto.NewID("probe")
		if _, err := h.Send(ctx, j.agentID, proto.TypeProbePorts, proto.ProbePorts{ProbeID: probeID, Targets: j.targets, Mode: mode}); err != nil {
			c.log.Warn("PROBE_PORTS não enviado", "agent_id", j.agentID, "err", err)
			continue
		}
		c.markProbing(j.agentID, mode)
		out = append(out, ProbeRequest{AgentID: j.agentID, ProbeID: probeID, Targets: len(j.targets), Mode: mode})
		c.broker.Publish(Event{Type: EventProbeStarted, NetworkID: networkID, AgentID: j.agentID, ProbeID: probeID, Total: len(j.targets)})
	}
	if len(out) == 0 {
		return nil, ErrNoAgent
	}
	return out, nil
}

// ProbeProgress implementa agents.ProgressSink: repassa o andamento da
// sondagem à UI. É efêmero, nada é gravado.
func (c *Control) ProbeProgress(ctx context.Context, agentID string, p proto.ProbeProgress) {
	nets, err := c.engine.AgentNetworks(ctx, agentID)
	if err != nil {
		return
	}
	c.publishAll(nets, Event{Type: EventProbeProgress, AgentID: agentID, ProbeID: p.ProbeID,
		Done: p.Done, Total: p.Total, Open: p.Open})
}

// AgentActivity implementa agents.ActivitySink: a UI relê o estado do agente.
func (c *Control) AgentActivity(ctx context.Context, agentID string) {
	c.agentStatus(ctx, agentID)
}

// AgentPaired implementa agents.Sink.
func (c *Control) AgentPaired(ctx context.Context, id, networkID, hostname, version, sourceIP string) error {
	return c.engine.AgentEnrolledIn(ctx, id, networkID, hostname, version, sourceIP)
}

// Redeem consome um token de pareamento emitido pela interface (agents.Redeemer).
func (c *Control) Redeem(ctx context.Context, tok, agentID string) (string, bool, error) {
	return c.engine.RedeemPairingToken(ctx, tok, agentID)
}

// AgentRevoked diz se o agente foi removido pela interface (agents.RevocationSink).
func (c *Control) AgentRevoked(ctx context.Context, id string) (bool, error) {
	return c.engine.AgentRevoked(ctx, id)
}

// AgentConnected implementa agents.Sink.
func (c *Control) AgentConnected(ctx context.Context, id, version string, protoVersion int) error {
	if err := c.engine.AgentConnected(ctx, id, version, protoVersion); err != nil {
		return err
	}
	c.agentStatus(ctx, id)
	return nil
}

// AgentOffline implementa agents.Sink.
func (c *Control) AgentOffline(ctx context.Context, id string, lastSeen time.Time) error {
	if err := c.engine.AgentOffline(ctx, id, lastSeen); err != nil {
		return err
	}
	c.agentStatus(ctx, id)
	return nil
}

func (c *Control) agentStatus(ctx context.Context, id string) {
	if nets, err := c.engine.AgentNetworks(ctx, id); err == nil {
		c.publishAll(nets, Event{Type: EventAgentStatus, AgentID: id})
	}
}

// SetBasePolicy guarda a política padrão dos agentes (a mesma do hub), para
// reenviá-la quando o interruptor de repetição mudar.
func (c *Control) SetBasePolicy(p proto.Policy) {
	c.mu.Lock()
	c.base = p
	c.mu.Unlock()
}

// AgentPolicy monta a política de um agente: a padrão com a pausa da
// varredura automática da rede dele (agents.Options.PolicyFor).
func (c *Control) AgentPolicy(ctx context.Context, agentID string, base proto.Policy) proto.Policy {
	if c.engine.RequireScanAuth() {
		// Na dúvida (erro de leitura), nenhuma rede liberada.
		base.ScanAuth = &proto.ScanAuth{Networks: []string{}}
	}
	netID, err := c.engine.AgentNetwork(ctx, agentID)
	if err != nil {
		return base
	}
	waiting := false
	if base.ScanAuth != nil {
		keys, err := c.engine.AllowedScanKeys(ctx, netID)
		if err != nil {
			c.log.Error("ler redes autorizadas", "network_id", netID, "err", err)
			return base
		}
		base.ScanAuth.Networks = keys
		// Agente antigo não conhece ScanAuth: o que dá para fazer é desligar a
		// varredura automática enquanto nada foi liberado.
		if waiting, err = c.oldAgentWaiting(ctx, agentID, netID, keys); err != nil {
			c.log.Error("ler autorizações pendentes", "network_id", netID, "err", err)
			waiting = true
		}
	}
	on, err := c.engine.AutoScan(ctx, netID)
	if err != nil {
		c.log.Error("ler varredura automática", "network_id", netID, "err", err)
		return base
	}
	base.AutoScanPaused = !on || waiting
	c.mu.Lock()
	if c.base.ScanIntervalSeconds > 0 {
		base.ScanIntervalSeconds = c.base.ScanIntervalSeconds
	}
	c.mu.Unlock()
	return base
}

// SetScanInterval troca o intervalo da varredura automática (parâmetro
// "Intervalo da varredura") e reenvia a POLICY a todos os agentes conectados.
// O agente recalcula a próxima varredura a partir da última; agente offline
// recebe o novo intervalo ao reconectar.
func (c *Control) SetScanInterval(ctx context.Context, seconds int) {
	c.mu.Lock()
	c.base.ScanIntervalSeconds = seconds
	base := c.base
	c.mu.Unlock()
	h := c.sender()
	if h == nil {
		return
	}
	for _, a := range h.List() {
		if !a.Connected {
			continue
		}
		if _, err := h.Send(ctx, a.ID, proto.TypePolicy, c.AgentPolicy(ctx, a.ID, base)); err != nil {
			c.log.Warn("POLICY não reenviada", "agent_id", a.ID, "err", err)
		}
	}
}

// SetAutoScan liga ou desliga a varredura automática da rede (interruptor
// "Repetir a cada 10 min" da v0.8.5): grava a escolha e reenvia a POLICY aos
// agentes conectados da rede. Agente offline recebe a política ao reconectar.
func (c *Control) SetAutoScan(ctx context.Context, networkID string, on bool) error {
	if err := c.engine.SetAutoScan(ctx, networkID, on); err != nil {
		return err
	}
	return c.resendPolicy(ctx, networkID)
}

// resendPolicy reenvia a POLICY aos agentes conectados do local e avisa a UI.
func (c *Control) resendPolicy(ctx context.Context, networkID string) error {
	h := c.sender()
	if h != nil {
		connected := map[string]bool{}
		for _, a := range h.List() {
			connected[a.ID] = a.Connected
		}
		list, err := c.engine.NetworkAgents(ctx, networkID)
		if err != nil {
			return err
		}
		for _, a := range list {
			if connected[a.ID] {
				c.sendPolicy(ctx, h, a.ID)
			}
		}
	}
	c.broker.Publish(Event{Type: EventAgentStatus, NetworkID: networkID})
	return nil
}

func (c *Control) sendPolicy(ctx context.Context, h Sender, agentID string) {
	c.mu.Lock()
	base := c.base
	c.mu.Unlock()
	if _, err := h.Send(ctx, agentID, proto.TypePolicy, c.AgentPolicy(ctx, agentID, base)); err != nil {
		c.log.Warn("POLICY não reenviada", "agent_id", agentID, "err", err)
	}
}
