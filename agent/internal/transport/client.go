// Package transport é o cliente WSS outbound do agente: conexão mTLS,
// negociação de versão, heartbeat, reconexão com backoff e reenvio do buffer.
package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/agent/internal/buffer"
	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/proto"
)

// Limites e tempos padrão.
const (
	DefaultBackoffMin = time.Second
	DefaultBackoffMax = time.Minute
	helloTimeout      = 10 * time.Second
	writeTimeout      = 10 * time.Second
	maxMessageBytes   = 1 << 20
	minHeartbeat      = time.Second
)

// Executor executa um comando já aprovado pelo guard. Devolve nil quando o
// comando não gera RESULT (ex.: POLICY).
type Executor interface {
	Execute(ctx context.Context, cmdID string, cmd any) (*proto.Result, error)
}

// Options configura o Client.
type Options struct {
	URL          string
	TLS          *tls.Config // com o certificado de cliente (mTLS)
	AgentID      string
	AgentVersion string
	Guard        *guard.Guard
	Buffer       *buffer.Store
	Exec         Executor
	Logger       *slog.Logger
	// Status, se não for nil, entra em cada HEARTBEAT (atividade e próxima
	// varredura do scheduler local).
	Status func() (activity string, nextScanAt time.Time, interval time.Duration, paused bool)
	// Networks, se não for nil, diz em que redes o host está (HEARTBEAT).
	Networks   func() []proto.LocalNetwork
	BackoffMin time.Duration
	BackoffMax time.Duration
	Now        func() time.Time
}

// Client mantém a sessão com o servidor. Run bloqueia até o contexto acabar.
type Client struct {
	o       Options
	started time.Time
	// runCtx vive enquanto Run roda: a execução de um comando continua mesmo
	// que a sessão caia, e o resultado fica no buffer.
	runCtx context.Context

	// sendMu serializa o reenvio do buffer e os envios ao vivo de Emit, para
	// que o servidor receba os resultados na ordem em que foram gravados.
	sendMu sync.Mutex

	mu    sync.Mutex
	conn  *websocket.Conn
	proto int
}

// New cria o Client.
func New(o Options) *Client {
	if o.BackoffMin <= 0 {
		o.BackoffMin = DefaultBackoffMin
	}
	if o.BackoffMax <= 0 {
		o.BackoffMax = DefaultBackoffMax
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Client{o: o, started: o.Now(), runCtx: context.Background()}
}

// errUpgrade indica que o servidor não fala nenhuma versão que o agente fala.
var errUpgrade = errors.New("servidor exige outra versão do protocolo")

// Run conecta e reconecta até ctx terminar. Enquanto desconectado, os
// resultados ficam no buffer.
func (c *Client) Run(ctx context.Context) error {
	c.runCtx = ctx
	backoff := c.o.BackoffMin
	for {
		established, err := c.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case errors.Is(err, errUpgrade):
			c.o.Logger.Error("sem versão de protocolo em comum; o agente segue coletando offline até ser atualizado", "err", err)
			backoff = c.o.BackoffMax
		case established:
			c.o.Logger.Warn("sessão com o servidor caiu; reconectando", "err", err)
			backoff = c.o.BackoffMin
		default:
			c.o.Logger.Warn("falha ao conectar ao servidor", "err", err, "retry_in", backoff.String())
		}
		// Jitter de ±20% evita que vários agentes reconectem juntos.
		wait := time.Duration(float64(backoff) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // jitter não precisa de CSPRNG
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if !established {
			backoff = min(backoff*2, c.o.BackoffMax)
		}
	}
}

// Emit grava um resultado no buffer e, se houver sessão, envia na hora.
// O resultado só sai do buffer quando o servidor confirmar com ACK.
func (c *Client) Emit(ctx context.Context, r proto.Result) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	v := c.proto
	conn := c.conn
	c.mu.Unlock()
	if v == 0 {
		v = proto.VersionMax
	}
	e, err := proto.New(proto.TypeResult, v, c.o.Now(), r)
	if err != nil {
		return err
	}
	if err := c.o.Buffer.Put(e); err != nil {
		return fmt.Errorf("gravar no buffer: %w", err)
	}
	if conn != nil {
		if err := write(ctx, conn, e); err != nil {
			c.o.Logger.Debug("envio adiado; resultado fica no buffer", "result_id", r.ResultID, "err", err)
		}
	}
	return nil
}

// Notify envia uma mensagem informativa (ex.: PROBE_PROGRESS) se houver sessão.
// Não passa pelo buffer: sem sessão, ou se o envio falhar, a mensagem se perde.
func (c *Client) Notify(ctx context.Context, typ string, payload any) {
	c.mu.Lock()
	v, conn := c.proto, c.conn
	c.mu.Unlock()
	if conn == nil || v == 0 {
		return
	}
	e, err := proto.New(typ, v, c.o.Now(), payload)
	if err != nil {
		return
	}
	// Sem sendMu: um reenvio longo do buffer não deve atrasar o andamento. A
	// escrita no websocket já é segura entre goroutines.
	if err := write(ctx, conn, e); err != nil {
		c.o.Logger.Debug("aviso efêmero não enviado", "type", typ, "err", err)
	}
}

func (c *Client) session(ctx context.Context) (established bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialCtx, dialCancel := context.WithTimeout(ctx, helloTimeout)
	defer dialCancel()
	conn, resp, err := websocket.Dial(dialCtx, c.o.URL, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: c.o.TLS}},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxMessageBytes)

	ack, err := c.handshake(dialCtx, conn)
	if err != nil {
		return false, err
	}
	c.o.Guard.SetProto(ack.Proto)
	c.o.Logger.Info("conectado ao servidor", "agent_id", ack.AgentID, "proto", ack.Proto, "buffered", c.o.Buffer.Len())

	// Reenvia o que ficou no buffer, em ordem, e só então libera os envios ao
	// vivo. Reenvio duplicado é seguro: o servidor deduplica por result_id.
	c.sendMu.Lock()
	if err := c.o.Buffer.ForEachPending(ctx, func(e *proto.Envelope) error {
		return write(ctx, conn, e)
	}); err != nil {
		c.sendMu.Unlock()
		return true, fmt.Errorf("reenviar buffer: %w", err)
	}
	c.mu.Lock()
	c.conn, c.proto = conn, ack.Proto
	c.mu.Unlock()
	c.sendMu.Unlock()
	// Atividade e próxima varredura já na conexão, sem esperar o heartbeat.
	c.SendStatus(ctx)
	defer func() {
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
	}()

	hb := time.Duration(ack.HeartbeatSeconds) * time.Second
	errCh := make(chan error, 2)
	go func() { errCh <- c.heartbeat(ctx, conn, max(hb, minHeartbeat)) }()
	go func() { errCh <- c.readLoop(ctx, conn) }()
	err = <-errCh
	return true, err
}

func (c *Client) heartbeatPayload() proto.Heartbeat {
	hb := proto.Heartbeat{
		UptimeSeconds: int64(c.o.Now().Sub(c.started).Seconds()),
		Buffered:      c.o.Buffer.Len(),
		Dropped:       c.o.Buffer.Dropped(),
	}
	if c.o.Status != nil {
		a, next, iv, paused := c.o.Status()
		hb.Activity = a
		hb.AutoScanPaused = paused
		if !next.IsZero() {
			hb.NextScanAt = next.UnixMilli()
		}
		hb.ScanIntervalSeconds = int(iv / time.Second)
	}
	if c.o.Networks != nil {
		hb.Networks = c.o.Networks()
	}
	return hb
}

// SendStatus manda um HEARTBEAT fora de hora, quando a atividade muda, para a
// UI não esperar o próximo heartbeat. Sem sessão, não faz nada.
func (c *Client) SendStatus(ctx context.Context) {
	c.Notify(ctx, proto.TypeHeartbeat, c.heartbeatPayload())
}

func (c *Client) handshake(ctx context.Context, conn *websocket.Conn) (*proto.HelloAck, error) {
	hello, err := proto.New(proto.TypeHello, proto.VersionMax, c.o.Now(), proto.Hello{
		AgentVersion:      c.o.AgentVersion,
		ProtoMin:          proto.VersionMin,
		ProtoMax:          proto.VersionMax,
		ActiveScanEnabled: c.o.Guard.Effective().ActiveScanEnabled,
		Buffered:          c.o.Buffer.Len(),
		ScanAuth:          c.o.Networks != nil,
	})
	if err != nil {
		return nil, err
	}
	if err := write(ctx, conn, hello); err != nil {
		return nil, fmt.Errorf("enviar HELLO: %w", err)
	}
	var e proto.Envelope
	if err := wsjson.Read(ctx, conn, &e); err != nil {
		return nil, fmt.Errorf("aguardar HELLO_ACK: %w", err)
	}
	switch e.Type {
	case proto.TypeHelloAck:
		var ack proto.HelloAck
		if err := e.DecodePayload(&ack); err != nil {
			return nil, err
		}
		if ack.Proto < proto.VersionMin || ack.Proto > proto.VersionMax {
			return nil, fmt.Errorf("%w: servidor escolheu v%d", errUpgrade, ack.Proto)
		}
		if ack.AgentID != c.o.AgentID {
			return nil, fmt.Errorf("servidor identificou o agente como %q, certificado diz %q", ack.AgentID, c.o.AgentID)
		}
		return &ack, nil
	case proto.TypeUpgradeRequired:
		var u proto.UpgradeRequired
		_ = e.DecodePayload(&u)
		return nil, fmt.Errorf("%w: servidor aceita v%d a v%d, agente v%d a v%d",
			errUpgrade, u.ServerProtoMin, u.ServerProtoMax, proto.VersionMin, proto.VersionMax)
	default:
		return nil, fmt.Errorf("resposta inesperada ao HELLO: %s", e.Type)
	}
}

func (c *Client) heartbeat(ctx context.Context, conn *websocket.Conn, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		hb, err := proto.New(proto.TypeHeartbeat, c.currentProto(), c.o.Now(), c.heartbeatPayload())
		if err != nil {
			return err
		}
		if err := write(ctx, conn, hb); err != nil {
			return fmt.Errorf("heartbeat: %w", err)
		}
		// O ping do WebSocket detecta servidor mudo (link meio-aberto).
		pingCtx, cancel := context.WithTimeout(ctx, writeTimeout)
		err = conn.Ping(pingCtx)
		cancel()
		if err != nil {
			return fmt.Errorf("servidor não respondeu ao ping: %w", err)
		}
	}
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		var e proto.Envelope
		if err := wsjson.Read(ctx, conn, &e); err != nil {
			return err
		}
		switch {
		case e.Type == proto.TypeAck:
			var a proto.Ack
			if err := e.DecodePayload(&a); err == nil {
				if err := c.o.Buffer.Ack(a.ResultIDs); err != nil {
					c.o.Logger.Error("falha ao apagar resultados confirmados do buffer", "err", err)
				}
			}
		case proto.IsCommand(e.Type) || e.Sig != "":
			c.handleCommand(ctx, conn, &e)
		default:
			c.o.Logger.Debug("mensagem ignorada", "type", e.Type, "id", e.ID)
		}
	}
}

func (c *Client) handleCommand(ctx context.Context, conn *websocket.Conn, e *proto.Envelope) {
	log := c.o.Logger.With("cmd_type", e.Type, "cmd_id", e.ID, "kid", e.KID)
	cmd, err := c.o.Guard.Check(e)
	ack := proto.CmdAck{CmdID: e.ID, Status: proto.CmdAccepted}
	if err != nil {
		var r *guard.Rejection
		if !errors.As(err, &r) {
			r = &guard.Rejection{Code: proto.RejectBadPayload, Reason: err.Error()}
		}
		ack.Status, ack.Code, ack.Reason = proto.CmdRejected, r.Code, r.Reason
		// Registro local de toda ordem recusada, para auditoria do cliente.
		log.Warn("comando recusado", "code", r.Code, "reason", r.Reason)
	} else {
		log.Info("comando aceito")
	}
	if m, err := proto.New(proto.TypeCmdAck, c.currentProto(), c.o.Now(), ack); err == nil {
		if err := write(ctx, conn, m); err != nil {
			log.Warn("falha ao enviar CMD_ACK", "err", err)
		}
	}
	if cmd == nil {
		return
	}
	// Execução fora do loop de leitura: varreduras reais vão levar segundos.
	go func() {
		res, err := c.o.Exec.Execute(c.runCtx, e.ID, cmd)
		if err != nil {
			log.Error("falha ao executar comando", "err", err)
			return
		}
		if res == nil {
			return
		}
		if err := c.Emit(c.runCtx, *res); err != nil {
			log.Error("falha ao registrar resultado", "err", err)
		}
	}()
}

func (c *Client) currentProto() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proto == 0 {
		return proto.VersionMax
	}
	return c.proto
}

func write(ctx context.Context, conn *websocket.Conn, e *proto.Envelope) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return conn.Write(ctx, websocket.MessageText, data)
}
