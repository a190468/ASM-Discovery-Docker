// Package crypto guarda o material criptográfico do asm-server: a CA interna
// que emite os certificados mTLS (servidor e agentes) e a chave Ed25519 de
// comando. As duas são independentes: vazar a chave TLS não permite assinar
// comandos, e vice-versa (ARCHITECTURE.md §6.2).
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Validades dos certificados emitidos pela CA interna.
const (
	caValidity     = 10 * 365 * 24 * time.Hour
	serverValidity = 397 * 24 * time.Hour
	AgentValidity  = 365 * 24 * time.Hour
)

// CA é a autoridade certificadora interna do servidor.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	key     crypto.Signer
}

// LoadOrCreateCA lê pki/ca.{key,crt} em dir ou cria uma CA nova.
func LoadOrCreateCA(dir string) (*CA, error) {
	keyPath, certPath := filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.crt")
	key, err := loadOrCreateECKey(keyPath)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // dentro do diretório de dados
	if errors.Is(err, os.ErrNotExist) {
		tmpl := &x509.Certificate{
			SerialNumber:          randSerial(),
			Subject:               pkix.Name{CommonName: "asm-discovery internal CA", Organization: []string{"ASM-Discovery"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(caValidity),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLenZero:        true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			return nil, err
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := writeFile(certPath, certPEM, 0o644); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("%s sem PEM", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		return nil, fmt.Errorf("%s não corresponde a %s", certPath, keyPath)
	}
	return &CA{Cert: cert, CertPEM: certPEM, key: key}, nil
}

// Pool devolve um CertPool só com esta CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// ServerCert emite o certificado TLS do servidor, reaproveitando a chave em
// keyPath para que o pin (SPKI) não mude entre reinícios. hosts são DNS ou IPs.
func (ca *CA) ServerCert(keyPath string, hosts []string) (tls.Certificate, error) {
	key, err := loadOrCreateECKey(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "asm-server"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(serverValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// SignAgentCSR emite o certificado de cliente de um agente. O CN é o agent_id;
// só a chave pública do CSR é aproveitada.
func (ca *CA) SignAgentCSR(csrPEM []byte, agentID string, now time.Time) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("CSR ausente ou não-PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CSR inválido: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("assinatura do CSR inválida: %w", err)
	}
	return ca.SignAgentKey(csr.PublicKey, agentID, now)
}

// SignAgentKey emite o certificado de cliente do agente para uma chave pública
// cuja posse já foi provada: pela assinatura do CSR no pareamento ou pelo mTLS
// na renovação.
func (ca *CA) SignAgentKey(pub crypto.PublicKey, agentID string, now time.Time) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, errors.New("curva ECDSA não suportada (use P-256 ou P-384)")
		}
	case ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("tipo de chave não suportado: %T", k)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: agentID, OrganizationalUnit: []string{"asm-agent"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(AgentValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// SPKIPin é o pin "sha256/<base64>" da chave pública do certificado, no mesmo
// formato que o agente aceita em ASM_SERVER_PIN.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

func loadOrCreateECKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // dentro do diretório de dados
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := parsePKCS8(data, path)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: esperava chave ECDSA, veio %T", path, k)
	}
	return ec, nil
}

func parsePKCS8(data []byte, path string) (any, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: PEM PRIVATE KEY ausente", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// writeFile grava de forma atômica, criando o diretório se preciso (0700 para
// arquivos privados, 0755 para públicos).
func writeFile(path string, data []byte, mode os.FileMode) error {
	dirMode := os.FileMode(0o700)
	if mode&0o004 != 0 {
		dirMode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil { // ignora a umask: o agente precisa ler os arquivos públicos
		return err
	}
	return os.Rename(tmp, path)
}

// WritePublicFile grava um arquivo público (CA, chave pública, pin, token de
// bootstrap) com permissão 0644.
func WritePublicFile(path string, data []byte) error {
	return writeFile(path, data, 0o644)
}
