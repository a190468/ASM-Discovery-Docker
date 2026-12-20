// Package control liga a interface web ao hub de agentes: "Varrer agora",
// a sondagem de portas que segue a varredura e os avisos em tempo real para a
// UI (WebSocket /api/ws) quando uma varredura termina.
package control

import (
	"sync"
)

// Tipos de evento enviados à UI.
const (
	EventScanStarted   = "scan_started"
	EventScanFinished  = "scan_finished"
	EventProbeStarted  = "probe_started"
	EventProbeFinished = "probe_finished"
	EventAgentStatus   = "agent_status"
	// Verificação do roteador (ROUTER_CHECK) pedida e resultado gravado.
	EventRouterStarted  = "router_check_started"
	EventRouterFinished = "router_check_finished"
	// Verificação de riscos (RISK_CHECK) pedida e resultado gravado; consulta
	// ao InternetDB gravada.
	EventRiskStarted      = "risk_check_started"
	EventRiskFinished     = "risk_check_finished"
	EventInternetFinished = "internet_check_finished"

	// Rede de visitantes: detecção da interface e teste de isolamento.
	EventIsolationStarted  = "isolation_started"
	EventIsolationFinished = "isolation_finished"
	// EventProbeProgress leva o andamento da sondagem (PROBE_PROGRESS do
	// agente), para o log da sessão mostrar "Sondando portas: X de Y…".
	EventProbeProgress = "probe_progress"
)

// Event é uma mensagem para a UI. Leva só o aviso: a UI busca os dados pela
// API, que aplica o RBAC de novo.
type Event struct {
	Type      string `json:"type"`
	NetworkID string `json:"network_id"`
	AgentID   string `json:"agent_id,omitempty"`
	ScanID    string `json:"scan_id,omitempty"`
	ProbeID   string `json:"probe_id,omitempty"`
	CheckID   string `json:"check_id,omitempty"`
	RouterID  string `json:"router_id,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
	// Em probe_progress: sondagens feitas, previstas e portas abertas. Em
	// probe_started, Total = aparelhos na sondagem.
	Done  int `json:"done,omitempty"`
	Total int `json:"total,omitempty"`
	Open  int `json:"open,omitempty"`
}

// Broker distribui eventos às conexões de UI, cada uma só com as redes em que
// o usuário tem papel.
type Broker struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
}

// Subscription é uma conexão de UI.
type Subscription struct {
	C        chan Event
	networks map[string]bool
	b        *Broker
}

// NewBroker cria o Broker.
func NewBroker() *Broker { return &Broker{subs: map[*Subscription]struct{}{}} }

// Subscribe registra uma conexão que recebe eventos das redes indicadas.
func (b *Broker) Subscribe(networks []string) *Subscription {
	s := &Subscription{C: make(chan Event, 32), networks: map[string]bool{}, b: b}
	for _, n := range networks {
		s.networks[n] = true
	}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	return s
}

// Close cancela a inscrição.
func (s *Subscription) Close() {
	s.b.mu.Lock()
	delete(s.b.subs, s)
	s.b.mu.Unlock()
}

// Publish entrega o evento a quem tem papel na rede. Conexão lenta perde o
// evento (a UI também recarrega ao reconectar), sem travar a ingestão.
func (b *Broker) Publish(e Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		if !s.networks[e.NetworkID] {
			continue
		}
		select {
		case s.C <- e:
		default:
		}
	}
}
