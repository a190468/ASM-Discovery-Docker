package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func TestCAPersistsAndServerPinIsStable(t *testing.T) {
	dir := t.TempDir()
	ca1, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := ca1.ServerCert(filepath.Join(dir, "server.key"), []string{"127.0.0.1", "asm.local"})
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ca1.Cert.Equal(ca2.Cert) {
		t.Fatal("CA mudou entre reinícios")
	}
	c2, _ := ca2.ServerCert(filepath.Join(dir, "server.key"), []string{"127.0.0.1"})
	if SPKIPin(c1.Leaf) != SPKIPin(c2.Leaf) {
		t.Fatal("pin do servidor mudou entre reinícios: agentes com pin parariam de conectar")
	}
	if _, err := c1.Leaf.Verify(x509.VerifyOptions{Roots: ca1.Pool(), DNSName: "asm.local"}); err != nil {
		t.Fatalf("certificado do servidor não valida na CA: %v", err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "ca.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key com permissão %v", st.Mode().Perm())
	}
}

func csrPEM(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignorado"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestSignAgentCSR(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := ca.SignAgentCSR(csrPEM(t), "agt_1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, _ := x509.ParseCertificate(block.Bytes)
	if cert.Subject.CommonName != "agt_1" {
		t.Fatalf("CN = %q: o agent_id é do servidor, não do CSR", cert.Subject.CommonName)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("certificado de agente inválido para mTLS: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("certificado de agente não pode servir como certificado de servidor")
	}

	bad := csrPEM(t)
	bad[len(bad)/2] ^= 0xff
	for name, in := range map[string][]byte{"vazio": nil, "corrompido": bad, "não-CSR": certPEM} {
		if _, err := ca.SignAgentCSR(in, "agt_1", time.Now()); err == nil {
			t.Errorf("%s: deveria falhar", name)
		}
	}
}

// A chave de comando (Ed25519) é independente da chave TLS (ECDSA da CA e do
// servidor): arquivos distintos, algoritmos distintos (ARCHITECTURE.md §6.2).
func TestCommandKeySeparateFromTLS(t *testing.T) {
	dir := t.TempDir()
	ca, _ := LoadOrCreateCA(filepath.Join(dir, "pki"))
	srv, _ := ca.ServerCert(filepath.Join(dir, "pki", "server.key"), nil)
	path := filepath.Join(dir, "keys", "command.key")
	s1, err := LoadOrCreateCommandKey(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := LoadOrCreateCommandKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !s1.PublicKey().Equal(s2.PublicKey()) {
		t.Fatal("chave de comando mudou entre reinícios")
	}
	if _, ok := srv.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Fatal("chave TLS deveria ser ECDSA")
	}

	e, _ := proto.NewCommand(proto.TypePing, 1, "agt_1", time.Now(), time.Minute, proto.Ping{})
	if err := s1.Sign(e); err != nil {
		t.Fatal(err)
	}
	if err := proto.Verify(map[string]ed25519.PublicKey{proto.KeyID(s1.PublicKey()): s1.PublicKey()}, e); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCommandKey(filepath.Join(dir, "pki", "ca.key")); err == nil {
		t.Fatal("chave ECDSA não pode ser usada como chave de comando")
	}
}

func TestWritePublicFileIsReadableByAgent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "boot", "ca.crt")
	if err := WritePublicFile(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	dst, _ := os.Stat(filepath.Dir(p))
	if st.Mode().Perm() != 0o644 || dst.Mode().Perm() != 0o755 {
		t.Fatalf("arquivo %v, diretório %v", st.Mode().Perm(), dst.Mode().Perm())
	}
}
