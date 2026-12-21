package agents

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
)

func (e *env) renew(t *testing.T, cert *tls.Certificate) (*proto.RenewResponse, int, error) {
	t.Helper()
	resp, err := e.client(cert).Post(e.srv.URL+proto.RenewPath, "application/json", nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out proto.RenewResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
	}
	return &out, resp.StatusCode, nil
}

// O certificado novo sai para o mesmo agente e a mesma chave, com prazo cheio,
// e abre o WebSocket.
func TestRenewIssuesCertForSameAgentAndKey(t *testing.T) {
	now := time.Now()
	e := newEnv(t, func(o *Options) { o.Now = func() time.Time { return now } })
	id, cert, _ := e.enroll(t, e.tokens.Issue(time.Hour))

	now = now.Add(200 * 24 * time.Hour)
	out, status, err := e.renew(t, cert)
	if err != nil || status != http.StatusOK || out.AgentID != id {
		t.Fatalf("renovação: %+v HTTP %d %v", out, status, err)
	}
	block, _ := pem.Decode([]byte(out.CertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != id {
		t.Fatalf("CN = %q, quer %q", leaf.Subject.CommonName, id)
	}
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(cert.PrivateKey.(*ecdsa.PrivateKey).Public()) {
		t.Fatal("a renovação trocou a chave do agente")
	}
	if want := now.Add(crypto.AgentValidity); leaf.NotAfter.Sub(want).Abs() > time.Minute {
		t.Fatalf("validade até %s, quer %s", leaf.NotAfter, want)
	}
	// NotBefore ficou no "futuro" do relógio do teste; a cadeia é conferida nele.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: e.ca.Pool(), CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewRequiresValidUnrevokedCert(t *testing.T) {
	sink := newFakeSink()
	e := newEnv(t, func(o *Options) { o.Sink = sink })
	id, cert, _ := e.enroll(t, e.tokens.Issue(time.Hour))

	if _, status, err := e.renew(t, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("sem certificado: HTTP %d %v, quer 401", status, err)
	}

	// Vencido: o TLS recusa, a renovação não ressuscita certificado.
	oldPEM, err := e.ca.SignAgentKey(cert.PrivateKey.(*ecdsa.PrivateKey).Public(), id, time.Now().Add(-crypto.AgentValidity-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(oldPEM)
	expired := &tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: cert.PrivateKey}
	if _, status, err := e.renew(t, expired); err == nil {
		t.Fatalf("certificado vencido passou: HTTP %d", status)
	} else if !strings.Contains(err.Error(), "expired certificate") {
		t.Fatalf("certificado vencido: erro inesperado %v", err)
	}

	sink.revoke(id)
	if _, status, err := e.renew(t, cert); err != nil || status != http.StatusForbidden {
		t.Fatalf("agente removido: HTTP %d %v, quer 403", status, err)
	}
}
