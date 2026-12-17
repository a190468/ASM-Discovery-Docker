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
	"net/http"
	"regexp"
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
	Tokens *Tokens
	Logger *slog.Logger
	// Policy é a política padrão enviada a cada agente ao conectar.
	Policy proto.Policy
	// Faixa de versões aceitas. Padrão: proto.VersionMin..proto.VersionMax.
	ProtoMin, ProtoMax int
	Heartbeat          time.Duration
	OfflineAfter       time.Duration
	Now                func() time.Time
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
}

type agentState struct {
	info  AgentInfo
	conn  *websocket.Conn
	pings map[string]bool // cmd_id de PINGs aguardando pong
}

// Hub mantém os agentes conectados.
type Hub struct {
	o Options

	mu     sync.Mutex
	agents map[string]*agentState
	seen   map[string]bool
	order  []string // FIFO de result_ids para limitar seen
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
	return &Hub{o: o, agents: map[string]*agentState{}, seen: map[string]bool{}}, nil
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

// Handler atende POST /v1/enroll e GET /ws/agent no listener de agentes.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+proto.EnrollPath, h.enroll)
	mux.HandleFunc("GET "+proto.AgentWSPath, h.serveWS)
	return mux
}

func (h *Hub) enroll(w http.ResponseWriter, r *http.Request) {
	var req proto.EnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "requisição inválida", http.StatusBadRequest)
		return
	}
	if !h.o.Tokens.Consume(req.Token) {
		h.o.Logger.Warn("pareamento recusado: token inválido, expirado ou já usado", "remote", r.RemoteAddr)
		http.Error(w, "token de pareamento inválido", http.StatusUnauthorized)
		return
	}
	id := proto.NewID("agt")
	certPEM, err := h.o.CA.SignAgentCSR([]byte(req.CSRPEM), id, h.o.Now())
	if err != nil {
		// O token já foi consumido: um CSR ruim exige token novo, de propósito.
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.o.Logger.Info("agente pareado", "agent_id", id, "hostname", req.Hostname, "agent_version", req.AgentVersion, "remote", r.RemoteAddr)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: id, CertPEM: string(certPEM)})
}

func (h *Hub) serveWS(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "certificado de cliente obrigatório", http.StatusUnauthorized)
		return
	}
	id := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if !agentIDPattern.MatchString(id) {
		http.Error(w, "certificado de cliente sem agent_id válido", http.StatusForbidden)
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
	ack, _ := proto.New(proto.TypeHelloAck, v, h.o.Now(),
		proto.HelloAck{Proto: v, AgentID: id, HeartbeatSeconds: int(h.o.Heartbeat / time.Second)})
	if err := write(ctx, conn, ack); err != nil {
		log.Warn("falha ao enviar HELLO_ACK", "err", err)
		return
	}
	log.Info("agente conectado", "proto", v, "version", hello.AgentVersion, "buffered", hello.Buffered,
		"active_scan_enabled", hello.ActiveScanEnabled)

	if _, err := h.Send(ctx, id, proto.TypePolicy, h.o.Policy); err != nil {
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
	st.info = AgentInfo{
		ID: id, Connected: true, Proto: v, Version: hello.AgentVersion,
		ConnectedAt: &now, LastSeen: &now, LastPingOK: st.info.LastPingOK,
		ActiveScanEnabled: hello.ActiveScanEnabled, Buffered: hello.Buffered,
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
			h.mu.Lock()
			if st, ok := h.agents[id]; ok {
				st.info.Buffered, st.info.Dropped = hb.Buffered, hb.Dropped
			}
			h.mu.Unlock()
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
	case proto.TypeResult:
		var r proto.Result
		if err := e.DecodePayload(&r); err != nil || r.ResultID == "" {
			log.Warn("RESULT inválido", "err", err)
			return
		}
		dup := h.markSeen(r.ResultID)
		if !dup {
			h.process(id, &r, log)
		}
		// ACK sempre, inclusive de duplicados: o agente só apaga do buffer com ACK.
		ack, _ := proto.New(proto.TypeAck, e.Proto, h.o.Now(), proto.Ack{ResultIDs: []string{r.ResultID}})
		if err := write(ctx, conn, ack); err != nil {
			log.Warn("falha ao enviar ACK", "err", err)
		}
	default:
		log.Debug("mensagem ignorada", "type", e.Type)
	}
}

// process trata um resultado novo. Persistência e eventos entram nos PRs de
// descoberta e persistência; aqui só o pong atualiza o estado.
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
