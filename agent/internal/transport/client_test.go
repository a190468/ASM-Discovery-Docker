package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/agent/internal/buffer"
	"github.com/a190468/asm-discovery-docker/agent/internal/commands"
	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/agent/internal/prober"
	"github.com/a190468/asm-discovery-docker/proto"
)

const testAgentID = "agt_000000000000000000000001"

var cmdKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))

// pki de teste: CA, certificado do servidor (127.0.0.1) e do agente.
type pki struct {
	caPEM      []byte
	caPath     string
	serverCert tls.Certificate
	agentCert  tls.Certificate
	pool       *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca de teste"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(cn string, eku x509.ExtKeyUsage, ips []net.IP) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{eku}, IPAddresses: ips, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	}
	p := &pki{
		caPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		serverCert: issue("asm-server", x509.ExtKeyUsageServerAuth, []net.IP{net.IPv4(127, 0, 0, 1)}),
		agentCert:  issue(testAgentID, x509.ExtKeyUsageClientAuth, nil),
		pool:       x509.NewCertPool(),
	}
	p.pool.AddCert(ca)
	p.caPath = filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p.caPath, p.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeServer é um asm-server mínimo controlado pelo teste.
type fakeServer struct {
	*httptest.Server
	sessions chan *fakeSession
	helloAck func(conn *websocket.Conn)
}

type fakeSession struct {
	conn *websocket.Conn
	done chan struct{}
}

func (s *fakeSession) send(t *testing.T, e *proto.Envelope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, s.conn, e); err != nil {
		t.Fatalf("enviar %s: %v", e.Type, err)
	}
}

// next lê a próxima mensagem que não seja HEARTBEAT.
func (s *fakeSession) next(t *testing.T, timeout time.Duration) (*proto.Envelope, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		var e proto.Envelope
		if err := wsjson.Read(ctx, s.conn, &e); err != nil {
			return nil, err
		}
		if e.Type != proto.TypeHeartbeat {
			return &e, nil
		}
	}
}

func newFakeServer(t *testing.T, p *pki) *fakeServer {
	t.Helper()
	fs := &fakeServer{sessions: make(chan *fakeSession, 4)}
	fs.helloAck = func(conn *websocket.Conn) {
		ack, _ := proto.New(proto.TypeHelloAck, 1, time.Now(), proto.HelloAck{Proto: 1, AgentID: testAgentID, HeartbeatSeconds: 30})
		_ = wsjson.Write(context.Background(), conn, ack)
	}
	fs.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "sem certificado", http.StatusUnauthorized)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		var hello proto.Envelope
		if err := wsjson.Read(r.Context(), conn, &hello); err != nil || hello.Type != proto.TypeHello {
			_ = conn.CloseNow()
			return
		}
		fs.helloAck(conn)
		s := &fakeSession{conn: conn, done: make(chan struct{})}
		fs.sessions <- s
		select {
		case <-s.done:
		case <-r.Context().Done():
		}
		_ = conn.CloseNow()
	}))
	fs.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{p.serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.pool,
	}
	fs.StartTLS()
	t.Cleanup(fs.Close)
	return fs
}

func (fs *fakeServer) wsURL() string {
	return "wss" + strings.TrimPrefix(fs.URL, "https") + proto.AgentWSPath
}

func (fs *fakeServer) waitSession(t *testing.T) *fakeSession {
	t.Helper()
	select {
	case s := <-fs.sessions:
		t.Cleanup(func() { close(s.done) })
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("agente não conectou")
		return nil
	}
}

type harness struct {
	client *Client
	buf    *buffer.Store
	cancel context.CancelFunc
	done   chan struct{}
}

func startClient(t *testing.T, p *pki, url string, active bool, runnerOpts ...func(*commands.Runner, *Client)) *harness {
	t.Helper()
	pub := cmdKey.Public().(ed25519.PublicKey)
	eff, err := guard.LocalPolicy{AllowedCIDRs: []string{"192.168.0.0/24"}, ActiveScanEnabled: active}.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(guard.Options{Keys: map[string]ed25519.PublicKey{proto.KeyID(pub): pub}, AgentID: testAgentID, Local: eff})
	if err != nil {
		t.Fatal(err)
	}
	buf, err := buffer.Open(filepath.Join(t.TempDir(), buffer.FileName), buffer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	tlsCfg, err := TLSConfig(p.caPath, "", &p.agentCert)
	if err != nil {
		t.Fatal(err)
	}
	runner := &commands.Runner{}
	c := New(Options{
		URL: url, TLS: tlsCfg, AgentID: testAgentID, AgentVersion: "test",
		Guard: g, Buffer: buf, Exec: runner,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		BackoffMin: 20 * time.Millisecond, BackoffMax: 100 * time.Millisecond,
	})
	for _, o := range runnerOpts {
		o(runner, c)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{client: c, buf: buf, cancel: cancel, done: make(chan struct{})}
	go func() { _ = c.Run(ctx); close(h.done) }()
	t.Cleanup(func() {
		cancel()
		<-h.done
	})
	return h
}

func signed(t *testing.T, typ string, payload any) *proto.Envelope {
	t.Helper()
	e, err := proto.NewCommand(typ, 1, testAgentID, time.Now(), time.Minute, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.Sign(cmdKey, e); err != nil {
		t.Fatal(err)
	}
	return e
}

func expect(t *testing.T, s *fakeSession, typ string) *proto.Envelope {
	t.Helper()
	e, err := s.next(t, 3*time.Second)
	if err != nil {
		t.Fatalf("aguardando %s: %v", typ, err)
	}
	if e.Type != typ {
		t.Fatalf("recebeu %s, esperava %s", e.Type, typ)
	}
	return e
}

func cmdAck(t *testing.T, e *proto.Envelope) proto.CmdAck {
	t.Helper()
	var a proto.CmdAck
	if err := e.DecodePayload(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSignedPingRoundTrip(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	h := startClient(t, p, fs.wsURL(), false)
	s := fs.waitSession(t)

	ping := signed(t, proto.TypePing, proto.Ping{})
	s.send(t, ping)
	if a := cmdAck(t, expect(t, s, proto.TypeCmdAck)); a.Status != proto.CmdAccepted || a.CmdID != ping.ID {
		t.Fatalf("CMD_ACK = %+v", a)
	}
	res := expect(t, s, proto.TypeResult)
	var r proto.Result
	if err := res.DecodePayload(&r); err != nil || r.Kind != proto.KindPong || r.CmdID != ping.ID {
		t.Fatalf("RESULT = %+v err=%v", r, err)
	}
	if h.buf.Len() != 1 {
		t.Fatalf("resultado deveria ficar no buffer até o ACK; len=%d", h.buf.Len())
	}
	ack, _ := proto.New(proto.TypeAck, 1, time.Now(), proto.Ack{ResultIDs: []string{r.ResultID}})
	s.send(t, ack)
	waitFor(t, func() bool { return h.buf.Len() == 0 }, "ACK não esvaziou o buffer")
}

// DoD: comando sem assinatura (ou com assinatura inválida) é rejeitado pelo
// agente real, de ponta a ponta, e não executa.
func TestContractClientRejectsUnsignedAndForgedCommands(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	startClient(t, p, fs.wsURL(), true)
	s := fs.waitSession(t)

	unsigned, _ := proto.NewCommand(proto.TypeRunScan, 1, testAgentID, time.Now(), time.Minute,
		proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/24"}})
	forger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	forged, _ := proto.NewCommand(proto.TypeExecActiveCheck, 1, testAgentID, time.Now(), time.Minute,
		proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22})
	_ = proto.Sign(forger, forged)
	forged.KID = proto.KeyID(cmdKey.Public().(ed25519.PublicKey))

	for _, tc := range []struct {
		env  *proto.Envelope
		code string
	}{{unsigned, proto.RejectUnsigned}, {forged, proto.RejectBadSignature}} {
		s.send(t, tc.env)
		a := cmdAck(t, expect(t, s, proto.TypeCmdAck))
		if a.Status != proto.CmdRejected || a.Code != tc.code || a.CmdID != tc.env.ID {
			t.Fatalf("CMD_ACK = %+v, esperava recusa %s", a, tc.code)
		}
	}
	// Nenhum RESULT pode chegar: o comando não executou.
	if e, err := s.next(t, 300*time.Millisecond); err == nil {
		t.Fatalf("agente produziu %s para comando recusado", e.Type)
	}
}

func TestKillSwitchRejectsActiveCheckEndToEnd(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	startClient(t, p, fs.wsURL(), false)
	s := fs.waitSession(t)

	s.send(t, signed(t, proto.TypeExecActiveCheck, proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22}))
	if a := cmdAck(t, expect(t, s, proto.TypeCmdAck)); a.Code != proto.RejectKillSwitch {
		t.Fatalf("CMD_ACK = %+v", a)
	}
}

type stubProber struct{}

func (stubProber) Probe(_ context.Context, req prober.Request) (*proto.ProbeResult, error) {
	req.Progress(proto.ProbeProgress{ProbeID: req.ProbeID, CmdID: req.CmdID, Done: 1, Total: 2})
	return &proto.ProbeResult{ProbeID: req.ProbeID, Catalog: "teste", TCPPorts: []int{22}, UDPPorts: []int{},
		Targets: []proto.ProbeTarget{{IP: req.Targets[0].String(), TCPOpen: []int{22}}}}, nil
}

// PROBE_PORTS assinado: CMD_ACK, PROBE_PROGRESS efêmero (fora do buffer) e
// PROBE_RESULT como RESULT kind=probe (no buffer até o ACK).
func TestProbePortsEndToEnd(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	h := startClient(t, p, fs.wsURL(), false, func(r *commands.Runner, c *Client) {
		r.Prober = stubProber{}
		r.Progress = func(pp proto.ProbeProgress) { c.Notify(context.Background(), proto.TypeProbeProgress, pp) }
	})
	s := fs.waitSession(t)

	cmd := signed(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1", Targets: []string{"192.168.0.10"}})
	s.send(t, cmd)
	if a := cmdAck(t, expect(t, s, proto.TypeCmdAck)); a.Status != proto.CmdAccepted {
		t.Fatalf("CMD_ACK = %+v (kill-switch desligado não pode barrar a sondagem)", a)
	}
	var pp proto.ProbeProgress
	if err := expect(t, s, proto.TypeProbeProgress).DecodePayload(&pp); err != nil || pp.CmdID != cmd.ID || pp.Done != 1 {
		t.Fatalf("PROBE_PROGRESS = %+v err=%v", pp, err)
	}
	var r proto.Result
	if err := expect(t, s, proto.TypeResult).DecodePayload(&r); err != nil || r.Kind != proto.KindProbe || r.CmdID != cmd.ID {
		t.Fatalf("RESULT = %+v err=%v", r, err)
	}
	if h.buf.Len() != 1 {
		t.Fatalf("só o PROBE_RESULT vai para o buffer; len=%d", h.buf.Len())
	}

	// Alvo fora da allowlist: recusado sem executar.
	s.send(t, signed(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p2", Targets: []string{"10.0.0.1"}}))
	if a := cmdAck(t, expect(t, s, proto.TypeCmdAck)); a.Code != proto.RejectPolicyDenied {
		t.Fatalf("CMD_ACK = %+v", a)
	}
	if e, err := s.next(t, 300*time.Millisecond); err == nil {
		t.Fatalf("agente produziu %s para sondagem recusada", e.Type)
	}
}

// Resultados sem ACK sobrevivem à queda da sessão e são reenviados, em ordem,
// ao reconectar; só saem do buffer depois do ACK.
func TestReconnectResendsBufferUntilAck(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	h := startClient(t, p, fs.wsURL(), false)
	s1 := fs.waitSession(t)

	for _, id := range []string{"res_a", "res_b"} {
		if err := h.client.Emit(context.Background(), proto.Result{ResultID: id, Kind: proto.KindScan}); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"res_a", "res_b"} {
		var r proto.Result
		_ = expect(t, s1, proto.TypeResult).DecodePayload(&r)
		if r.ResultID != want {
			t.Fatalf("sessão 1: %s, esperava %s", r.ResultID, want)
		}
	}
	_ = s1.conn.Close(websocket.StatusGoingAway, "queda simulada") // sem ACK

	s2 := fs.waitSession(t)
	var got []string
	for range 2 {
		var r proto.Result
		_ = expect(t, s2, proto.TypeResult).DecodePayload(&r)
		got = append(got, r.ResultID)
	}
	if strings.Join(got, ",") != "res_a,res_b" {
		t.Fatalf("reenvio = %v", got)
	}
	ack, _ := proto.New(proto.TypeAck, 1, time.Now(), proto.Ack{ResultIDs: got})
	s2.send(t, ack)
	waitFor(t, func() bool { return h.buf.Len() == 0 }, "buffer não esvaziou após ACK")
}

func TestEmitWhileOfflineIsBuffered(t *testing.T) {
	p := newPKI(t)
	h := startClient(t, p, "wss://127.0.0.1:1/ws/agent", false) // ninguém escutando
	if err := h.client.Emit(context.Background(), proto.Result{ResultID: "res_off", Kind: proto.KindScan}); err != nil {
		t.Fatal(err)
	}
	if h.buf.Len() != 1 {
		t.Fatalf("len = %d", h.buf.Len())
	}
}

func TestUpgradeRequired(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	fs.helloAck = func(conn *websocket.Conn) {
		m, _ := proto.New(proto.TypeUpgradeRequired, 2, time.Now(), proto.UpgradeRequired{ServerProtoMin: 2, ServerProtoMax: 3})
		_ = wsjson.Write(context.Background(), conn, m)
	}
	h := startClient(t, p, fs.wsURL(), false)
	h.cancel()
	<-h.done
	c := New(h.client.o)
	_, err := c.session(context.Background())
	if !errors.Is(err, errUpgrade) {
		t.Fatalf("err = %v, quer errUpgrade", err)
	}
}

func TestTLSPinning(t *testing.T) {
	p := newPKI(t)
	fs := newFakeServer(t, p)
	goodPin := SPKIPin(p.serverCert.Leaf)

	dial := func(cfg *tls.Config) error {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, resp, err := websocket.Dial(ctx, fs.wsURL(), &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if conn != nil {
			_ = conn.CloseNow()
		}
		return err
	}
	for _, tc := range []struct {
		name, ca, pin string
		ok            bool
	}{
		{"só CA", p.caPath, "", true},
		{"só pin correto", "", goodPin, true},
		{"CA + pin correto", p.caPath, goodPin, true},
		{"CA + pin errado", p.caPath, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false},
		{"pin errado sem CA", "", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := TLSConfig(tc.ca, tc.pin, &p.agentCert)
			if err != nil {
				t.Fatal(err)
			}
			if err := dial(cfg); (err == nil) != tc.ok {
				t.Fatalf("dial err = %v, quer ok=%v", err, tc.ok)
			}
		})
	}
	// CA de outro servidor: recusa.
	other := newPKI(t)
	cfg, _ := TLSConfig(other.caPath, "", &p.agentCert)
	if err := dial(cfg); err == nil {
		t.Fatal("servidor com CA desconhecida aceito")
	}
	if _, err := TLSConfig("", "", nil); err == nil {
		t.Fatal("sem CA nem pin deveria falhar")
	}
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}
