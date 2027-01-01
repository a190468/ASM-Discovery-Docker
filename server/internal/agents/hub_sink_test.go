package agents

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/proto"
)

type fakeSink struct {
	mu        sync.Mutex
	fail      bool
	stored    map[string]bool
	ingests   int
	enrolled  []string
	networks  []string
	revoked   map[string]bool
	connected []string
	offline   []string
	progress  []proto.ProbeProgress
	activity  int
	seen      []string
}

func (s *fakeSink) AgentNetworksSeen(_ context.Context, _ string, nets []proto.LocalNetwork) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range nets {
		s.seen = append(s.seen, n.Key)
	}
	return nil
}

func (s *fakeSink) AgentActivity(context.Context, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activity++
}

func (s *fakeSink) ProbeProgress(_ context.Context, _ string, p proto.ProbeProgress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.progress = append(s.progress, p)
}

func newFakeSink() *fakeSink { return &fakeSink{stored: map[string]bool{}} }

func (s *fakeSink) Ingest(_ context.Context, _ string, r *proto.Result) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ingests++
	if s.fail {
		return false, errors.New("disco cheio")
	}
	if s.stored[r.ResultID] {
		return true, nil
	}
	s.stored[r.ResultID] = true
	return false, nil
}

func (s *fakeSink) AgentPaired(_ context.Context, id, networkID, _, _, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrolled = append(s.enrolled, id)
	s.networks = append(s.networks, networkID)
	return nil
}

func (s *fakeSink) AgentRevoked(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[id], nil
}

func (s *fakeSink) revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = map[string]bool{id: true}
}

func (s *fakeSink) AgentConnected(_ context.Context, id, _ string, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = append(s.connected, id)
	return nil
}

func (s *fakeSink) AgentOffline(_ context.Context, id string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.offline = append(s.offline, id)
	return nil
}

func (s *fakeSink) get(f func(*fakeSink) int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return f(s)
}

// connect pareia, abre o WSS e consome HELLO_ACK, POLICY e PING.
func connect(t *testing.T, e *env) (string, *websocket.Conn) {
	t.Helper()
	id, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, err := e.dial(t, cert)
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, proto.TypeHello, hello(1, 1))
	for range 3 {
		_ = recv(t, conn)
	}
	return id, conn
}

// ACK só depois do commit: com falha ao persistir não há ACK, e o reenvio do
// buffer recebe ACK quando o banco volta.
func TestResultAckOnlyAfterCommit(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	id, conn := connect(t, e)
	if sink.get(func(s *fakeSink) int { return len(s.enrolled) }) != 1 || sink.get(func(s *fakeSink) int { return len(s.connected) }) != 1 {
		t.Fatalf("pareamento/conexão não chegaram ao Sink: %+v", sink)
	}
	_ = id

	sink.mu.Lock()
	sink.fail = true
	sink.mu.Unlock()
	res := proto.Result{ResultID: "res_scan1", Kind: proto.KindScan, ObservedAt: time.Now().UnixMilli()}
	send(t, conn, proto.TypeResult, res)
	// Lê sem timeout curto demais: a conexão não pode cair por isso.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	var m proto.Envelope
	err := wsjson.Read(ctx, conn, &m)
	cancel()
	if err == nil {
		t.Fatalf("ACK sem commit: %+v", m)
	}
	// O timeout de leitura fecha a conexão do lado do cliente; reconecta.
	_, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn2, _, err := e.dial(t, cert)
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn2, proto.TypeHello, hello(1, 1))
	for range 3 {
		_ = recv(t, conn2)
	}

	sink.mu.Lock()
	sink.fail = false
	sink.mu.Unlock()
	for range 2 { // reenvio + duplicado: ACK nos dois
		send(t, conn2, proto.TypeResult, res)
		a := recv(t, conn2)
		var ack proto.Ack
		if a.Type != proto.TypeAck || a.DecodePayload(&ack) != nil || len(ack.ResultIDs) != 1 || ack.ResultIDs[0] != "res_scan1" {
			t.Fatalf("ACK = %+v", a)
		}
	}
	if n := sink.get(func(s *fakeSink) int { return len(s.stored) }); n != 1 {
		t.Fatalf("stored = %d", n)
	}
}

// Agente desconectado vira offline uma vez só depois de OfflineAfter; reconexão
// rearma o aviso.
func TestHubReportsOfflineOnce(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink; o.OfflineAfter = 150 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go e.hub.Run(ctx, []string{"agt_000000000000000000000000"}, 20*time.Millisecond)

	id, conn := connect(t, e)
	_ = conn.Close(websocket.StatusNormalClosure, "")
	waitFor(t, func() bool { return sink.get(func(s *fakeSink) int { return len(s.offline) }) == 2 })
	time.Sleep(200 * time.Millisecond)
	sink.mu.Lock()
	got := append([]string(nil), sink.offline...)
	sink.mu.Unlock()
	if len(got) != 2 || !slices.Contains(got, id) || !slices.Contains(got, "agt_000000000000000000000000") {
		t.Fatalf("offline = %v", got)
	}
}

// PROBE_PROGRESS chega ao Sink (para a UI) sem ACK e sem ir para o banco.
func TestProbeProgressReachesSink(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	_, conn := connect(t, e)
	send(t, conn, proto.TypeProbeProgress, proto.ProbeProgress{ProbeID: "prb_1", Done: 10, Total: 208, Open: 3})
	deadline := time.Now().Add(2 * time.Second)
	for sink.get(func(s *fakeSink) int { return len(s.progress) }) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("PROBE_PROGRESS não chegou ao Sink")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sink.mu.Lock()
	p := sink.progress[0]
	ing := sink.ingests
	sink.mu.Unlock()
	if p.Done != 10 || p.Total != 208 || p.ProbeID != "prb_1" || ing != 0 {
		t.Fatalf("progresso = %+v, ingests = %d", p, ing)
	}
}

// HEARTBEAT com atividade: o hub guarda e avisa o Sink só quando muda.
func TestHeartbeatActivity(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	id, conn := connect(t, e)
	next := time.Now().Add(6 * time.Minute).UnixMilli()
	hb := proto.Heartbeat{Activity: proto.ActivityProbing, NextScanAt: next, ScanIntervalSeconds: 600}
	send(t, conn, proto.TypeHeartbeat, hb)
	send(t, conn, proto.TypeHeartbeat, hb) // igual: sem aviso
	hb.Activity = proto.ActivityIdle
	send(t, conn, proto.TypeHeartbeat, hb)
	waitUntil := time.Now().Add(2 * time.Second)
	for sink.get(func(s *fakeSink) int { return s.activity }) < 2 {
		if time.Now().After(waitUntil) {
			t.Fatal("atividade não chegou ao Sink")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := sink.get(func(s *fakeSink) int { return s.activity }); n != 2 {
		t.Fatalf("avisos = %d, quero 2", n)
	}
	for _, a := range e.hub.List() {
		if a.ID == id {
			if a.Activity != proto.ActivityIdle || a.NextScanAt == nil || a.NextScanAt.UnixMilli() != next || a.ScanIntervalSeconds != 600 {
				t.Fatalf("info = %+v", a)
			}
			return
		}
	}
	t.Fatal("agente fora da lista")
}

// fakeRedeemer imita os tokens emitidos pela interface: cada um vale uma vez e
// leva a rede de destino.
type fakeRedeemer map[string]string

func (f fakeRedeemer) Redeem(_ context.Context, tok, _ string) (string, bool, error) {
	net, ok := f[tok]
	delete(f, tok)
	return net, ok, nil
}

// Token emitido pela interface leva o agente para a rede dele; o do bootstrap
// continua indo para a padrão. O pareamento entrega a chave de comando.
func TestEnrollNetworkAndCommandKey(t *testing.T) {
	sink := newFakeSink()
	ui := fakeRedeemer{"tok-cliente": "net_cliente"}
	boot := NewTokens(nil)
	e := newEnv(t, func(o *Options) { o.Sink = sink; o.Tokens = Redeemers{boot, ui} })
	e.tokens = boot

	if _, _, code := e.enroll(t, "tok-cliente"); code != 200 {
		t.Fatalf("token da interface recusado: %d", code)
	}
	if _, _, code := e.enroll(t, "tok-cliente"); code != 401 {
		t.Fatalf("token reutilizado deveria dar 401, deu %d", code)
	}
	if _, _, code := e.enroll(t, boot.Issue(0)); code != 200 {
		t.Fatalf("token do bootstrap recusado: %d", code)
	}
	if got := sink.networks; !slices.Equal(got, []string{"net_cliente", ""}) {
		t.Fatalf("redes no pareamento = %v", got)
	}
	want, _ := proto.MarshalPublicKeyPEM(e.signer.PublicKey())
	if e.lastCommandPub != string(want) {
		t.Fatalf("pareamento não entregou a chave de comando: %q", e.lastCommandPub)
	}
}

// Agente removido não abre mais o WebSocket e Forget derruba a sessão aberta.
func TestRevokedAgentIsRefused(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	id, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, err := e.dial(t, cert)
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, proto.TypeHello, hello(1, 1))
	for range 3 {
		_ = recv(t, conn)
	}

	sink.mu.Lock()
	sink.revoked = map[string]bool{id: true}
	sink.mu.Unlock()
	e.hub.Forget(id)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var m proto.Envelope
	if err := wsjson.Read(ctx, conn, &m); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("Forget deveria fechar a sessão com PolicyViolation: %v", err)
	}
	for _, a := range e.hub.List() {
		if a.ID == id {
			t.Fatal("agente removido continua na lista ao vivo")
		}
	}
	if _, resp, err := e.dial(t, cert); err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("agente removido deveria receber 403 no WebSocket: %v %v", resp, err)
	}
}

// As redes do HEARTBEAT chegam ao Sink ao conectar e quando mudam.
func TestHeartbeatNetworks(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	_, conn := connect(t, e)
	hb := proto.Heartbeat{Networks: []proto.LocalNetwork{{Key: "a", Interface: "eth0"}}}
	send(t, conn, proto.TypeHeartbeat, hb)
	send(t, conn, proto.TypeHeartbeat, hb) // igual: sem aviso
	hb.Networks = []proto.LocalNetwork{{Key: "b", Interface: "eth0"}}
	send(t, conn, proto.TypeHeartbeat, hb)
	waitFor(t, func() bool { return sink.get(func(s *fakeSink) int { return len(s.seen) }) >= 2 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if strings.Join(sink.seen, " ") != "a b" {
		t.Fatalf("redes = %v", sink.seen)
	}
	if l := e.hub.List(); len(l) != 1 || len(l[0].Networks) != 1 || l[0].Networks[0].Key != "b" {
		t.Fatalf("info = %+v", l)
	}
}
