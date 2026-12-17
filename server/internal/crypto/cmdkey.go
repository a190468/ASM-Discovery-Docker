package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/a190468/asm-discovery-docker/proto"
)

// CommandSigner assina comandos para os agentes. A implementação em arquivo
// serve ao Marco 1; em implantações MSP a mesma interface pode ser atendida por
// um KMS/HSM, para que a chave não fique no host do servidor.
type CommandSigner interface {
	Sign(e *proto.Envelope) error
	PublicKey() ed25519.PublicKey
}

// FileSigner guarda a chave Ed25519 de comando num arquivo PKCS#8 (0600).
type FileSigner struct {
	priv ed25519.PrivateKey
}

// LoadOrCreateCommandKey lê a chave de comando em path ou cria uma nova.
func LoadOrCreateCommandKey(path string) (*FileSigner, error) {
	data, err := os.ReadFile(path) //nolint:gosec // caminho vem da configuração do operador
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		return &FileSigner{priv: priv}, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := parsePKCS8(data, path)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: a chave de comando deve ser Ed25519, veio %T", path, k)
	}
	return &FileSigner{priv: priv}, nil
}

// Sign assina o envelope.
func (s *FileSigner) Sign(e *proto.Envelope) error { return proto.Sign(s.priv, e) }

// PublicKey devolve a chave pública que os agentes devem confiar.
func (s *FileSigner) PublicKey() ed25519.PublicKey {
	pub, _ := s.priv.Public().(ed25519.PublicKey)
	return pub
}
