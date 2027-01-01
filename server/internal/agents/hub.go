// Package agents é o hub de agentes do asm-server: pareamento (token de uso
// único → certificado mTLS), WebSocket de agentes com negociação de versão,
// envio de comandos assinados e recepção idempotente de resultados.
package agents

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
)

// Parâmetros da sessão (ARCHITECTURE.md §3.2 e §4.2).
const (
	DefaultHeartbeat    = 30 * time.Second
	DefaultOfflineAfter = 90 * time.Second
	DefaultCommandTTL   = 60 * time.Second
	helloTimeout        = 10 * time.Second
	writeTimeout        = 10 * time.Second
	maxMessageBytes     = 1 << 20
	dedupSize           = 10_000
)

var agentIDPattern = regexp.MustCompile(`^agt_[0-9a-f]{24}$`)

// Options configura o Hub.
type Options struct {
	CA     *crypto.CA
	Signer crypto.CommandSigner
	// Tokens consome os tokens de pareamento (bootstrap em memória e os
	// emitidos pela interface). Ver Redeemers.
	Tokens Redeemer
	Logger *slog.Logger
	// Policy é a política padrão enviada a cada agente ao conectar.
	Policy proto.Policy
	// PolicyFor, se definida, monta a política de cada agente a partir da
	// padrão (ex.: a pausa da varredura automática da rede dele).
	PolicyFor func(ctx context.Context, agentID string, base proto.Policy) proto.Policy
	// Faixa de versões aceitas. Padrão: proto.VersionMin..proto.VersionMax.
	ProtoMin, ProtoMax int
	Heartbeat          time.Duration
	OfflineAfter       time.Duration
	Now                func() time.Time
	// Sink persiste resultados e o ciclo de vida dos agentes (pacote inventory).
	// Com Sink, a deduplicação por result_id é a do banco e o ACK só sai depois
	// do commit. Sem Sink (testes do protocolo), a deduplicação fica em memória.
	Sink Sink
}

// Sink é o destino persistente dos resultados e dos eventos de agente.
type Sink interface {
	// Ingest grava o resultado numa transação. dup = result_id já processado.
	// Erro = nada gravado: o hub não manda ACK e o agente reenvia do buffer.
	Ingest(ctx context.Context, agentID string, r *proto.Result) (dup bool, err error)
	// AgentPaired grava o agente recém-pareado na rede do token (vazio = padrão).
	AgentPaired(ctx context.Context, id, networkID, hostname, version, sourceIP string) error
	AgentConnected(ctx context.Context, id, version string, protoVersion int) error
	// AgentOffline é chamado uma vez quando o agente fica sem mensagens além de
	// OfflineAfter (ARCHITECTURE.md §4.2).
	AgentOffline(ctx context.Context, id string, lastSeen time.Time) error
}

// RevocationSink, se o Sink também o implementar, diz se um agente foi
// removido pela interface: o certificado dele deixa de abrir o WebSocket.
type RevocationSink interface {
	AgentRevoked(ctx context.Context, id string) (bool, error)
}

// ProgressSink, se o Sink também o implementar, recebe o PROBE_PROGRESS do
// agente (efêmero: não vai para o banco nem leva ACK).
type ProgressSink interface {
	ProbeProgress(ctx context.Context, agentID string, p proto.ProbeProgress)
}

// AckSink, se o Sink também o implementar, recebe cada CMD_ACK do agente (o
// Scan ativo espera a recusa de um EXEC_ACTIVE_CHECK).
type AckSink interface {
	CommandAck(ctx context.Context, agentID string, a proto.CmdAck)
}

// ActivitySink, se o Sink também o implementar, é avisado quando a atividade
// do agente (varrendo, sondando, ocioso) ou a próxima varredura automática
// muda, para a UI atualizar o cartão de Monitoramento.
type ActivitySink interface {
	AgentActivity(ctx context.Context, agentID string)
}

// NetworkSink, se o Sink também o implementar, recebe as redes em que o agente
// está (HEARTBEAT), ao conectar e quando mudam.
type NetworkSink interface {
	AgentNetworksSeen(ctx context.Context, agentID string, nets []proto.LocalNetwork) error
}

// AgentInfo é o estado de um agente exposto pela API.
type AgentInfo struct {
	ID                string     `json:"id"`
	Connected         bool       `json:"connected"`
	Proto             int        `json:"proto,omitempty"`
	Version           string     `json:"version,omitempty"`
	ConnectedAt       *time.Time `json:"connected_at,omitempty"`
	LastSeen          *time.Time `json:"last_seen,omitempty"`
	LastPingOK        *time.Time `json:"last_ping_ok,omitempty"`
	ActiveScanEnabled bool       `json:"active_scan_enabled"`
	Buffered          int        `json:"buffered"`
	Dropped           int64      `json:"dropped"`
	LastRejection     string     `json:"last_rejection,omitempty"`
	// Activity, NextScanAt e ScanIntervalSeconds vêm do último HEARTBEAT
	// (scheduler local do agente). Vazios com agente antigo.
	Activity            string     `json:"activity,omitempty"`
	NextScanAt          *time.Time `json:"next_scan_at,omitempty"`
	ScanIntervalSeconds int        `json:"scan_interval_seconds,omitempty"`
	// AutoScanPaused: o agente aplicou a pausa da varredura automática.
	AutoScanPaused bool `json:"auto_scan_paused,omitempty"`
	// ScanAuth: o agente só varre rede autorizada. Networks são as redes em que
	// ele está agora.
	ScanAuth bool                 `json:"scan_auth,omitempty"`
	Networks []proto.LocalNetwork `json:"networks,omitempty"`
}

type agentState struct {
	info  AgentInfo
	conn  *websocket.Conn
	pings map[string]bool // cmd_id de PINGs aguardando pong
	// offlineReported: AgentOffline já foi chamado desde a última conexão.
	offlineReported bool
}

// Hub mantém os agentes conectados.
type Hub struct {
	o Options

	mu     sync.Mutex
	agents map[string]*agentState
	seen   map[string]bool
	order  []string // FIFO de result_ids para limitar seen
	// commandPub é a chave pública de comando (PEM), entregue no pareamento.
	commandPub string
}

// New cria o Hub.
func New(o Options) (*Hub, error) {
	if o.CA == nil || o.Signer == nil || o.Tokens == nil {
		return nil, errors.New("hub de agentes precisa de CA, chave de comando e tokens")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.ProtoMin == 0 && o.ProtoMax == 0 {
		o.ProtoMin, o.ProtoMax = proto.VersionMin, proto.VersionMax
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = DefaultHeartbeat
	}
	if o.OfflineAfter <= 0 {
		o.OfflineAfter = DefaultOfflineAfter
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	pub, err := proto.MarshalPublicKeyPEM(o.Signer.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("chave pública de comando: %w", err)
	}
	return &Hub{o: o, agents: map[string]*agentState{}, seen: map[string]bool{}, commandPub: string(pub)}, nil
}

// Forget derruba a conexão do agente e o tira da lista ao vivo (agente
// removido pela interface). O WebSocket recusa as próximas tentativas pelo
// RevocationSink.
func (h *Hub) Forget(id string) {
	h.mu.Lock()
	st, ok := h.agents[id]
	delete(h.agents, id)
	h.mu.Unlock()
	if ok && st.conn != nil {
		conn := st.conn
		go func() { _ = conn.Close(websocket.StatusPolicyViolation, "agente removido deste servidor") }()
	}
}

// TLSConfig é a configuração do listener de agentes: TLS 1.3, certificado do
// servidor emitido pela CA interna e certificado de cliente verificado quando
// apresentado (o pareamento acontece antes de o agente ter um).
func (h *Hub) TLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    h.o.CA.Pool(),
	}
}

// Handler atende POST /v1/enroll, POST /v1/renew e GET /ws/agent no listener de agentes.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+proto.EnrollPath, h.enroll)
	mux.HandleFunc("POST "+proto.RenewPath, h.renew)
	mux.HandleFunc("GET "+proto.AgentWSPath, h.serveWS)
	return mux
}

func (h *Hub) enroll(w http.ResponseWriter, r *http.Request) {
	var req proto.EnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "requisição inválida", http.StatusBadRequest)
		return
	}
	id := proto.NewID("agt")
	netID, ok, err := h.o.Tokens.Redeem(r.Context(), req.Token, id)
	if err != nil {
		h.o.Logger.Error("falha ao consultar token de pareamento", "err", err)
		http.Error(w, "erro interno", http.StatusInternalServerError)
		return
	}
	if !ok {
		h.o.Logger.Warn("pareamento recusado: token inválido, expirado ou já usado", "remote", r.RemoteAddr)
		http.Error(w, "token de pareamento inválido", http.StatusUnauthorized)
		return
	}
	certPEM, err := h.o.CA.SignAgentCSR([]byte(req.CSRPEM), id, h.o.Now())
	if err != nil {
		// O token já foi consumido: um CSR ruim exige token novo, de propósito.
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.o.Logger.Info("agente pareado", "agent_id", id, "hostname", req.Hostname, "agent_version", req.AgentVersion, "remote", r.RemoteAddr)
	if h.o.Sink != nil {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if err := h.o.Sink.AgentPaired(r.Context(), id, netID, req.Hostname, req.AgentVersion, host); err != nil {
			h.o.Logger.Error("falha ao gravar pareamento do agente", "agent_id", id, "err", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: id, CertPEM: string(certPEM), CommandPubPEM: h.commandPub})
}

// renew emite um certificado novo para o agente que apresenta o atual. A chave
// é a mesma: a renovação nunca passa a identidade para outra chave.
func (h *Hub) renew(w http.ResponseWriter, r *http.Request) {
	id, ok := h.authAgent(w, r)
	if !ok {
		return
	}
	cur := r.TLS.VerifiedChains[0][0]
	certPEM, err := h.o.CA.SignAgentKey(cur.PublicKey, id, h.o.Now())
	if err != nil {
		h.o.Logger.Error("falha ao renovar o certificado do agente", "agent_id", id, "err", err)
		http.Error(w, "erro interno", http.StatusInternalServerError)
		return
	}
	h.o.Logger.Info("certificado do agente renovado", "agent_id", id, "old_not_after", cur.NotAfter, "remote", r.RemoteAddr)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proto.RenewResponse{AgentID: id, CertPEM: string(certPEM)})
}

// authAgent identifica o agente pelo certificado de cliente e recusa o que foi
// removido pela interface. Com ok = false, a resposta de erro já foi enviada.
func (h *Hub) authAgent(w http.ResponseWriter, r *http.Request) (id string, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "certificado de cliente obrigatório", http.StatusUnauthorized)
		return "", false
	}
	id = r.TLS.VerifiedChains[0][0].Subject.CommonName
	if !agentIDPattern.MatchString(id) {
		http.Error(w, "certificado de cliente sem agent_id válido", http.StatusForbidden)
		return "", false
	}
	if rs, ok := h.o.Sink.(RevocationSink); ok {
		revoked, err := rs.AgentRevoked(r.Context(), id)
		if err != nil {
			http.Error(w, "erro interno", http.StatusInternalServerError)
			return "", false
		}
		if revoked {
			h.o.Logger.Warn("agente removido tentou conectar", "agent_id", id, "remote", r.RemoteAddr)
			http.Error(w, "agente removido deste servidor", http.StatusForbidden)
			return "", false
		}
	}
	return id, true
}

func (h *Hub) serveWS(w http.ResponseWriter, r *http.Request) {
	id, ok := h.authAgent(w, r)
	if !ok {
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxMessageBytes)
	log := h.o.Logger.With("agent_id", id)

	ctx := r.Context()
	v, hello, err := h.handshake(ctx, conn)
	if err != nil {
		log.Warn("handshake do agente falhou", "err", err)
		return
	}
	h.register(id, conn, v, hello)
	defer h.unregister(id, conn)
	if h.o.Sink != nil {
		if err := h.o.Sink.AgentConnected(ctx, id, hello.AgentVersion, v); err != nil {
			log.Error("falha ao gravar conexão do agente", "err", err)
		}
	}
	ack, _ := proto.New(proto.TypeHelloAck, v, h.o.Now(),
		proto.HelloAck{Proto: v, AgentID: id, HeartbeatSeconds: int(h.o.Heartbeat / time.Second)})
	if err := write(ctx, conn, ack); err != nil {
		log.Warn("falha ao enviar HELLO_ACK", "err", err)
		return
	}
	log.Info("agente conectado", "proto", v, "version", hello.AgentVersion, "buffered", hello.Buffered,
		"active_scan_enabled", hello.ActiveScanEnabled)

	if _, err := h.Send(ctx, id, proto.TypePolicy, h.Policy(ctx, id)); err != nil {
		log.Warn("falha ao enviar POLICY", "err", err)
		return
	}
	if err := h.Ping(ctx, id); err != nil {
		log.Warn("falha ao enviar PING", "err", err)
		return
	}

	for {
		readCtx, cancel := context.WithTimeout(ctx, h.o.OfflineAfter)
		var e proto.Envelope
		err := wsjson.Read(readCtx, conn, &e)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				log.Warn("agente sem mensagens além do limite; considerado offline", "limit", h.o.OfflineAfter.String())
			} else {
				log.Info("agente desconectado", "err", err)
			}
			return
		}
		h.touch(id)
		h.handle(ctx, conn, id, &e, log)
	}
}

func (h *Hub) handshake(ctx context.Context, conn *websocket.Conn) (int, *proto.Hello, error) {
	hctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	var e proto.Envelope
	if err := wsjson.Read(hctx, conn, &e); err != nil {
		return 0, nil, fmt.Errorf("aguardar HELLO: %w", err)
	}
	if e.Type != proto.TypeHello {
		_ = conn.Close(websocket.StatusPolicyViolation, "HELLO esperado")
		return 0, nil, fmt.Errorf("primeira mensagem %q, esperava HELLO", e.Type)
	}
	var hello proto.Hello
	if err := e.DecodePayload(&hello); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "HELLO inválido")
		return 0, nil, err
	}
	v, ok := proto.Negotiate(hello.ProtoMin, hello.ProtoMax, h.o.ProtoMin, h.o.ProtoMax)
	if !ok {
		m, _ := proto.New(proto.TypeUpgradeRequired, h.o.ProtoMax, h.o.Now(),
			proto.UpgradeRequired{ServerProtoMin: h.o.ProtoMin, ServerProtoMax: h.o.ProtoMax})
		_ = write(hctx, conn, m)
		_ = conn.Close(websocket.StatusPolicyViolation, "versão de protocolo incompatível")
		return 0, nil, fmt.Errorf("sem versão comum: agente v%d..v%d, servidor v%d..v%d",
			hello.ProtoMin, hello.ProtoMax, h.o.ProtoMin, h.o.ProtoMax)
	}
	return v, &hello, nil
}

func (h *Hub) register(id string, conn *websocket.Conn, v int, hello *proto.Hello) {
	now := h.o.Now().UTC()
	h.mu.Lock()
	st, ok := h.agents[id]
	if !ok {
		st = &agentState{}
		h.agents[id] = st
	}
	old := st.conn
	st.conn = conn
	st.pings = map[string]bool{}
	st.offlineReported = false
	st.info = AgentInfo{
		ID: id, Connected: true, Proto: v, Version: hello.AgentVersion,
		ConnectedAt: &now, LastSeen: &now, LastPingOK: st.info.LastPingOK,
		ActiveScanEnabled: hello.ActiveScanEnabled, Buffered: hello.Buffered,
		ScanAuth: hello.ScanAuth,
	}
	h.mu.Unlock()
	if old != nil {
		// Close espera o handshake de fechamento; não pode atrasar a sessão nova.
		go func() {
			_ = old.Close(websocket.StatusPolicyViolation, "substituída por nova conexão do mesmo agente")
		}()
	}
}

func (h *Hub) unregister(id string, conn *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if st, ok := h.agents[id]; ok && st.conn == conn {
		st.conn = nil
		st.info.Connected = false
	}
}

func (h *Hub) touch(id string) {
	now := h.o.Now().UTC()
	h.mu.Lock()
	if st, ok := h.agents[id]; ok {
		st.info.LastSeen = &now
	}
	h.mu.Unlock()
}

func (h *Hub) handle(ctx context.Context, conn *websocket.Conn, id string, e *proto.Envelope, log *slog.Logger) {
	switch e.Type {
	case proto.TypeHeartbeat:
		var hb proto.Heartbeat
		if e.DecodePayload(&hb) == nil {
			var next *time.Time
			if hb.NextScanAt > 0 {
				t := time.UnixMilli(hb.NextScanAt).UTC()
				next = &t
			}
			changed, moved := false, false
			h.mu.Lock()
			if st, ok := h.agents[id]; ok {
				st.info.Buffered, st.info.Dropped = hb.Buffered, hb.Dropped
				changed = st.info.Activity != hb.Activity || !sameTime(st.info.NextScanAt, next) ||
					st.info.ScanIntervalSeconds != hb.ScanIntervalSeconds || st.info.AutoScanPaused != hb.AutoScanPaused
				st.info.Activity, st.info.NextScanAt, st.info.ScanIntervalSeconds = hb.Activity, next, hb.ScanIntervalSeconds
				st.info.AutoScanPaused = hb.AutoScanPaused
				moved = !slices.Equal(st.info.Networks, hb.Networks)
				st.info.Networks = hb.Networks
			}
			h.mu.Unlock()
			if ns, ok := h.o.Sink.(NetworkSink); ok && moved && len(hb.Networks) > 0 {
				if err := ns.AgentNetworksSeen(ctx, id, hb.Networks); err != nil {
					log.Error("gravar as redes do agente", "err", err)
					// Tenta de novo no próximo heartbeat.
					h.mu.Lock()
					if st, ok := h.agents[id]; ok {
						st.info.Networks = nil
					}
					h.mu.Unlock()
				}
				changed = true
			}
			if as, ok := h.o.Sink.(ActivitySink); ok && changed {
				as.AgentActivity(ctx, id)
			}
		}
	case proto.TypeProbeProgress:
		var p proto.ProbeProgress
		if ps, ok := h.o.Sink.(ProgressSink); ok && e.DecodePayload(&p) == nil {
			ps.ProbeProgress(ctx, id, p)
		}
	case proto.TypeCmdAck:
		var a proto.CmdAck
		if e.DecodePayload(&a) != nil {
			return
		}
		if a.Status == proto.CmdRejected {
			log.Warn("agente recusou comando", "cmd_id", a.CmdID, "code", a.Code, "reason", a.Reason)
			h.mu.Lock()
			if st, ok := h.agents[id]; ok {
				st.info.LastRejection = a.Code + ": " + a.Reason
			}
			h.mu.Unlock()
		}
		if as, ok := h.o.Sink.(AckSink); ok {
			as.CommandAck(ctx, id, a)
		}
	case proto.TypeResult:
		var r proto.Result
		if err := e.DecodePayload(&r); err != nil || r.ResultID == "" {
			log.Warn("RESULT inválido", "err", err)
			return
		}
		var dup bool
		if h.o.Sink != nil {
			var err error
			if dup, err = h.o.Sink.Ingest(ctx, id, &r); err != nil {
				// Sem ACK: o resultado continua no buffer do agente e volta depois.
				log.Error("falha ao persistir resultado; sem ACK", "result_id", r.ResultID, "kind", r.Kind, "err", err)
				return
			}
		} else {
			dup = h.markSeen(r.ResultID)
		}
		if !dup {
			h.process(id, &r, log)
		}
		// ACK depois do commit, inclusive de duplicados: o agente só apaga do buffer com ACK.
		ack, _ := proto.New(proto.TypeAck, e.Proto, h.o.Now(), proto.Ack{ResultIDs: []string{r.ResultID}})
		if err := write(ctx, conn, ack); err != nil {
			log.Warn("falha ao enviar ACK", "err", err)
		}
	default:
		log.Debug("mensagem ignorada", "type", e.Type)
	}
}

// process trata um resultado novo, já persistido pelo Sink. Aqui só o pong
// atualiza o estado em memória.
func (h *Hub) process(id string, r *proto.Result, log *slog.Logger) {
	log.Info("resultado recebido", "result_id", r.ResultID, "kind", r.Kind, "cmd_id", r.CmdID,
		"observed_at", time.UnixMilli(r.ObservedAt).UTC().Format(time.RFC3339))
	if r.Kind != proto.KindPong {
		return
	}
	now := h.o.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if st, ok := h.agents[id]; ok && st.pings[r.CmdID] {
		delete(st.pings, r.CmdID)
		st.info.LastPingOK = &now
	}
}

func (h *Hub) markSeen(resultID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen[resultID] {
		return true
	}
	h.seen[resultID] = true
	h.order = append(h.order, resultID)
	if len(h.order) > dedupSize {
		delete(h.seen, h.order[0])
		h.order = h.order[1:]
	}
	return false
}

// ErrAgentOffline indica que o agente não tem sessão aberta.
var ErrAgentOffline = errors.New("agente offline")

// Policy é a política de um agente: a padrão, ajustada por PolicyFor.
func (h *Hub) Policy(ctx context.Context, agentID string) proto.Policy {
	if h.o.PolicyFor != nil {
		return h.o.PolicyFor(ctx, agentID, h.o.Policy)
	}
	return h.o.Policy
}

// Send assina e envia um comando ao agente. Devolve o cmd_id.
func (h *Hub) Send(ctx context.Context, agentID, typ string, payload any) (string, error) {
	h.mu.Lock()
	st, ok := h.agents[agentID]
	var conn *websocket.Conn
	var v int
	if ok {
		conn, v = st.conn, st.info.Proto
	}
	h.mu.Unlock()
	if conn == nil {
		return "", ErrAgentOffline
	}
	e, err := proto.NewCommand(typ, v, agentID, h.o.Now(), DefaultCommandTTL, payload)
	if err != nil {
		return "", err
	}
	if err := h.o.Signer.Sign(e); err != nil {
		return "", fmt.Errorf("assinar comando: %w", err)
	}
	if typ == proto.TypePing {
		h.mu.Lock()
		st.pings[e.ID] = true
		h.mu.Unlock()
	}
	return e.ID, write(ctx, conn, e)
}

// Ping envia um PING assinado; o pong atualiza AgentInfo.LastPingOK.
func (h *Hub) Ping(ctx context.Context, agentID string) error {
	_, err := h.Send(ctx, agentID, proto.TypePing, proto.Ping{})
	return err
}

// List devolve os agentes conhecidos desde o início do processo.
func (h *Hub) List() []AgentInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]AgentInfo, 0, len(h.agents))
	for _, st := range h.agents {
		out = append(out, st.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func write(ctx context.Context, conn *websocket.Conn, e *proto.Envelope) error {
	if e == nil {
		return errors.New("mensagem nula")
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return conn.Write(ctx, websocket.MessageText, data)
}

// Run vigia agentes desconectados e chama Sink.AgentOffline quando passam de
// OfflineAfter sem mensagens. Agentes que o banco conhece (known) e que não
// reconectarem até OfflineAfter depois do início também são reportados, com o
// relógio contando a partir de agora (um reinício do servidor não é queda do
// agente). Bloqueia até ctx terminar.
func (h *Hub) Run(ctx context.Context, known []string, tick time.Duration) {
	if h.o.Sink == nil {
		return
	}
	if tick <= 0 {
		tick = 5 * time.Second
	}
	start := h.o.Now().UTC()
	h.mu.Lock()
	for _, id := range known {
		if _, ok := h.agents[id]; !ok {
			t := start
			h.agents[id] = &agentState{info: AgentInfo{ID: id, LastSeen: &t}}
		}
	}
	h.mu.Unlock()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		h.checkOffline(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *Hub) checkOffline(ctx context.Context) {
	now := h.o.Now()
	type due struct {
		id   string
		seen time.Time
	}
	var list []due
	h.mu.Lock()
	for id, st := range h.agents {
		if st.conn != nil || st.offlineReported || st.info.LastSeen == nil {
			continue
		}
		if now.Sub(*st.info.LastSeen) >= h.o.OfflineAfter {
			list = append(list, due{id, *st.info.LastSeen})
		}
	}
	h.mu.Unlock()
	for _, d := range list {
		if err := h.o.Sink.AgentOffline(ctx, d.id, d.seen); err != nil {
			h.o.Logger.Error("falha ao gravar agente offline", "agent_id", d.id, "err", err)
			continue
		}
		h.o.Logger.Warn("agente offline", "agent_id", d.id, "last_seen", d.seen.Format(time.RFC3339))
		h.mu.Lock()
		if st, ok := h.agents[d.id]; ok && st.conn == nil {
			st.offlineReported = true
		}
		h.mu.Unlock()
	}
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
