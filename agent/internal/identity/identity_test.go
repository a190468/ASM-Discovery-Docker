package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// enrollServer imita POST /v1/enroll: aceita um token uma única vez.
// commandPub é a chave de comando que o servidor de teste entrega no pareamento.
var commandPub = func() string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := proto.MarshalPublicKeyPEM(pub)
	return string(b)
}()

func enrollServer(t *testing.T, token string, agentID string) *httptest.Server {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	used := false
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req proto.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Token != token || used {
			http.Error(w, "token inválido", http.StatusUnauthorized)
			return
		}
		used = true
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: agentID},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
		_ = json.NewEncoder(w).Encode(proto.EnrollResponse{
			AgentID: agentID, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			CommandPubPEM: commandPub,
		})
	}))
}

func TestEnrollSavesIdentityAndTokenIsSingleUse(t *testing.T) {
	srv := enrollServer(t, "tok", "agt_abc")
	defer srv.Close()
	dir := t.TempDir()

	if _, err := Load(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load antes do pareamento: %v", err)
	}
	id, err := Enroll(context.Background(), srv.Client(), srv.URL+proto.EnrollPath, "tok", "test", dir)
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != "agt_abc" {
		t.Fatalf("agent_id = %q", id.AgentID)
	}
	loaded, err := Load(dir)
	if err != nil || loaded.AgentID != "agt_abc" {
		t.Fatalf("Load: %+v %v", loaded, err)
	}
	if st, err := os.Stat(dir + "/agent.key"); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("chave privada deve ser 0600: %v %v", st.Mode(), err)
	}
	if b, err := os.ReadFile(dir + "/" + CommandPubFile); err != nil || string(b) != commandPub {
		t.Fatalf("chave de comando do pareamento não foi guardada: %q %v", b, err)
	}

	_, err = Enroll(context.Background(), srv.Client(), srv.URL+proto.EnrollPath, "tok", "test", t.TempDir())
	var ee *EnrollError
	if !errors.As(err, &ee) || ee.Status != http.StatusUnauthorized {
		t.Fatalf("token reutilizado: err = %v", err)
	}
}

func TestEnrollRejectsMismatchedAgentID(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "agt_x", CertPEM: "lixo"})
	}))
	defer srv.Close()
	if _, err := Enroll(context.Background(), srv.Client(), srv.URL, "tok", "test", t.TempDir()); err == nil {
		t.Fatal("certificado inválido deveria falhar")
	}
}
