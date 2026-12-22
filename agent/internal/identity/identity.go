// Package identity cuida da identidade mTLS do agente: chave privada gerada
// localmente, pareamento com token de uso único e certificado emitido pela CA
// interna do servidor (ARCHITECTURE.md §6.2, item 1).
package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const (
	keyFile  = "agent.key"
	certFile = "agent.crt"
	// CommandPubFile guarda a chave de comando recebida no pareamento (agente
	// remoto sem ASM_COMMAND_PUBKEY_FILE). Escrita só no pareamento.
	CommandPubFile = "command.pub"
)

// Identity é a identidade do agente.
type Identity struct {
	AgentID string
	Cert    tls.Certificate
	// NotAfter é a validade do certificado.
	NotAfter time.Time
}

// Load lê a identidade salva em dir. Devolve os.ErrNotExist se o agente ainda
// não foi pareado.
func Load(dir string) (*Identity, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, certFile)) //nolint:gosec // dentro do DataDir
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, keyFile)) //nolint:gosec // dentro do DataDir
	if err != nil {
		return nil, err
	}
	return fromPEM(certPEM, keyPEM)
}

func fromPEM(certPEM, keyPEM []byte) (*Identity, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("identidade do agente inválida: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	if leaf.Subject.CommonName == "" {
		return nil, errors.New("certificado do agente sem CN (agent_id)")
	}
	return &Identity{AgentID: leaf.Subject.CommonName, Cert: cert, NotAfter: leaf.NotAfter}, nil
}

// Enroll gera a chave do agente, envia o CSR com o token de pareamento e salva
// chave e certificado em dir. O client deve autenticar o servidor (CA ou pin).
func Enroll(ctx context.Context, client *http.Client, url, token, agentVersion, dir string) (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "asm-agent"},
	}, key)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(proto.EnrollRequest{
		Token:        token,
		CSRPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		AgentVersion: agentVersion,
		Hostname:     hostname,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pareamento: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, &EnrollError{Status: resp.StatusCode, Body: string(bytes.TrimSpace(data))}
	}
	var er proto.EnrollResponse
	if err := json.Unmarshal(data, &er); err != nil {
		return nil, fmt.Errorf("resposta de pareamento inválida: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	id, err := fromPEM([]byte(er.CertPEM), keyPEM)
	if err != nil {
		return nil, err
	}
	if id.AgentID != er.AgentID {
		return nil, fmt.Errorf("agent_id %q difere do CN do certificado %q", er.AgentID, id.AgentID)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(dir, keyFile), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if er.CommandPubPEM != "" {
		if _, err := proto.ParsePublicKeysPEM([]byte(er.CommandPubPEM)); err != nil {
			return nil, fmt.Errorf("chave de comando do pareamento: %w", err)
		}
		// Antes do certificado: sem certificado o agente pareia de novo, então
		// nunca fica um certificado sem a chave que veio com ele.
		if err := writeAtomic(filepath.Join(dir, CommandPubFile), []byte(er.CommandPubPEM), 0o644); err != nil {
			return nil, err
		}
	}
	if err := writeAtomic(filepath.Join(dir, certFile), []byte(er.CertPEM), 0o644); err != nil {
		return nil, err
	}
	return id, nil
}

// EnrollError é uma recusa do servidor ao pareamento (ex.: token inválido).
type EnrollError struct {
	Status int
	Body   string
}

func (e *EnrollError) Error() string {
	return fmt.Sprintf("servidor recusou o pareamento (HTTP %d): %s", e.Status, e.Body)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) //nolint:gosec // dentro do DataDir
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	// Sync antes do rename: queda de energia não pode deixar a identidade vazia.
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
