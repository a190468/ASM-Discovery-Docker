package agents

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
)

type env struct {
	hub    *Hub
	srv    *httptest.Server
	ca     *crypto.CA
	signer *crypto.FileSigner
	tokens *Tokens
	// lastCommandPub: chave de comando da última resposta de pareamento.
	lastCommandPub string
}

func newEnv(t *testing.T, mut ...func(*Options)) *env {
	t.Helper()
	dir := t.TempDir()
	ca, err := crypto.LoadOrCreateCA(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.LoadOrCreateCommandKey(filepath.Join(dir, "keys", "command.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.ServerCert(filepath.Join(dir, "pki", "server.key"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{
		CA: ca, Signer: signer, Tokens: NewTokens(nil),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Policy: proto.Policy{ScanIntervalSeconds: 600},
	}
	for _, m := range mut {
		m(&o)
	}
	hub, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = hub.TLSConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	toks, _ := o.Tokens.(*Tokens)
	return &env{hub: hub, srv: srv, ca: ca, signer: signer, tokens: toks}
}

func (e *env) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.ca.Pool()}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

// enroll faz o pareamento como o agente faria e devolve o certificado mTLS.
func (e *env) enroll(t *testing.T, token string) (string, *tls.Certificate, int) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	body, _ := json.Marshal(proto.EnrollRequest{
		Token: token, AgentVersion: "test",
		CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	resp, err := e.client(nil).Post(e.srv.URL+proto.EnrollPath, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", nil, resp.StatusCode
	}
	var er proto.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatal(err)
	}
	e.lastCommandPub = er.CommandPubPEM
	keyDER, _ := x509.MarshalPKCS8PrivateKey(k)
	cert, err := tls.X509KeyPair([]byte(er.CertPEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return er.AgentID, &cert, resp.StatusCode
}

func (e *env) dial(t *testing.T, cert *tls.Certificate) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "wss" + strings.TrimPrefix(e.srv.URL, "https") + proto.AgentWSPath
	conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: e.client(cert)})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if conn != nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	return conn, resp, err
}

func send(t *testing.T, conn *websocket.Conn, typ string, payload any) {
	t.Helper()
	m, err := proto.New(typ, 1, time.Now(), payload)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, conn, m); err != nil {
		t.Fatal(err)
	}
}

func recv(t *testing.T, conn *websocket.Conn) *proto.Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var e proto.Envelope
	if err := wsjson.Read(ctx, conn, &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

func hello(min, max int) proto.Hello {
	return proto.Hello{AgentVersion: "test", ProtoMin: min, ProtoMax: max}
}

func TestEnrollTokenIsSingleUse(t *testing.T) {
	e := newEnv(t)
	tok := e.tokens.Issue(0)
	id, cert, code := e.enroll(t, tok)
	if code != http.StatusOK || !agentIDPattern.MatchString(id) || cert == nil {
		t.Fatalf("pareamento: code=%d id=%q", code, id)
	}
	if _, _, code := e.enroll(t, tok); code != http.StatusUnauthorized {
		t.Fatalf("token reutilizado: code=%d", code)
	}
	if _, _, code := e.enroll(t, "inventado"); code != http.StatusUnauthorized {
		t.Fatalf("token inventado: code=%d", code)
	}
}

func TestTokenTTL(t *testing.T) {
	now := time.Now()
	tk := NewTokens(func() time.Time { return now })
	tok := tk.Issue(time.Minute)
	now = now.Add(2 * time.Minute)
	if tk.Consume(tok) {
		t.Fatal("token expirado aceito")
	}
}

func TestWSRequiresClientCert(t *testing.T) {
	e := newEnv(t)
	_, resp, err := e.dial(t, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sem certificado: err=%v resp=%v", err, resp)
	}
}

// Contrato do lado do servidor: depois do HELLO, todo comando sai assinado pela
// chave de comando, endereçado ao agent_id do certificado e com nonce/exp.
func TestContractServerSendsSignedCommands(t *testing.T) {
	e := newEnv(t)
	id, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, err := e.dial(t, cert)
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, proto.TypeHello, hello(1, 1))

	ack := recv(t, conn)
	var ha proto.HelloAck
	if ack.Type != proto.TypeHelloAck || ack.DecodePayload(&ha) != nil || ha.AgentID != id || ha.Proto != 1 {
		t.Fatalf("HELLO_ACK = %+v / %+v", ack, ha)
	}

	trusted := map[string]ed25519.PublicKey{proto.KeyID(e.signer.PublicKey()): e.signer.PublicKey()}
	var ping *proto.Envelope
	for _, want := range []string{proto.TypePolicy, proto.TypePing} {
		cmd := recv(t, conn)
		if cmd.Type != want {
			t.Fatalf("recebeu %s, esperava %s", cmd.Type, want)
		}
		if err := proto.Verify(trusted, cmd); err != nil {
			t.Fatalf("%s sem assinatura válida: %v", cmd.Type, err)
		}
		if cmd.To != id || cmd.Nonce == "" || cmd.Exp <= cmd.TS || cmd.Exp-cmd.TS > proto.MaxCommandTTL.Milliseconds() {
			t.Fatalf("%s mal formado: %+v", cmd.Type, cmd)
		}
		ping = cmd
	}

	// Pong duplicado: processado uma vez, ACK nas duas.
	pong := proto.Result{ResultID: "res_1", CmdID: ping.ID, Kind: proto.KindPong, ObservedAt: time.Now().UnixMilli()}
	for range 2 {
		send(t, conn, proto.TypeResult, pong)
		a := recv(t, conn)
		var ack proto.Ack
		if a.Type != proto.TypeAck || a.DecodePayload(&ack) != nil || len(ack.ResultIDs) != 1 || ack.ResultIDs[0] != "res_1" {
			t.Fatalf("ACK = %+v", a)
		}
	}
	list := e.hub.List()
	if len(list) != 1 || !list[0].Connected || list[0].LastPingOK == nil || list[0].ID != id {
		t.Fatalf("List = %+v", list)
	}

	send(t, conn, proto.TypeCmdAck, proto.CmdAck{CmdID: "cmd_x", Status: proto.CmdRejected, Code: proto.RejectPolicyDenied, Reason: "fora"})
	send(t, conn, proto.TypeHeartbeat, proto.Heartbeat{Buffered: 4, Dropped: 1})
	waitFor(t, func() bool {
		l := e.hub.List()[0]
		return l.Buffered == 4 && l.Dropped == 1 && strings.HasPrefix(l.LastRejection, proto.RejectPolicyDenied)
	})

	_ = conn.Close(websocket.StatusNormalClosure, "")
	waitFor(t, func() bool { return !e.hub.List()[0].Connected })
	if _, err := e.hub.Send(context.Background(), id, proto.TypePing, proto.Ping{}); !errors.Is(err, ErrAgentOffline) {
		t.Fatalf("Send com agente offline: %v", err)
	}
}

func TestUpgradeRequiredWithoutCommonVersion(t *testing.T) {
	e := newEnv(t)
	_, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, err := e.dial(t, cert)
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, proto.TypeHello, hello(2, 3))
	m := recv(t, conn)
	var u proto.UpgradeRequired
	if m.Type != proto.TypeUpgradeRequired || m.DecodePayload(&u) != nil || u.ServerProtoMax != proto.VersionMax {
		t.Fatalf("esperava UPGRADE_REQUIRED, veio %+v", m)
	}
	if len(e.hub.List()) != 0 {
		t.Fatal("agente sem versão comum não pode ser registrado")
	}
}

func TestFirstMessageMustBeHello(t *testing.T) {
	e := newEnv(t)
	_, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, _ := e.dial(t, cert)
	send(t, conn, proto.TypeResult, proto.Result{ResultID: "res_1"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var m proto.Envelope
	if err := wsjson.Read(ctx, conn, &m); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("esperava fechamento por violação de política, veio %v", err)
	}
}

func TestSilentAgentIsDisconnected(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.OfflineAfter = 200 * time.Millisecond })
	_, cert, _ := e.enroll(t, e.tokens.Issue(0))
	conn, _, _ := e.dial(t, cert)
	send(t, conn, proto.TypeHello, hello(1, 1))
	waitFor(t, func() bool { l := e.hub.List(); return len(l) == 1 && l[0].Connected })
	waitFor(t, func() bool { return !e.hub.List()[0].Connected })
}

func TestNewConnectionReplacesOld(t *testing.T) {
	e := newEnv(t)
	_, cert, _ := e.enroll(t, e.tokens.Issue(0))
	c1, _, _ := e.dial(t, cert)
	send(t, c1, proto.TypeHello, hello(1, 1))
	waitFor(t, func() bool { return len(e.hub.List()) == 1 })
	c2, _, _ := e.dial(t, cert)
	send(t, c2, proto.TypeHello, hello(1, 1))
	_ = recv(t, c2)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		var m proto.Envelope
		if err := wsjson.Read(ctx, c1, &m); err != nil {
			break // conexão antiga fechada
		}
	}
	if l := e.hub.List(); len(l) != 1 || !l[0].Connected {
		t.Fatalf("List = %+v", l)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condição não atingida")
}
