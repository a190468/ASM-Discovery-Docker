package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// MaxCommandTTL é o maior intervalo exp - ts aceito num comando.
const MaxCommandTTL = 5 * time.Minute

// signingContext separa o domínio da assinatura: uma assinatura de comando v1 não
// vale para nenhum outro uso da mesma chave.
const signingContext = "asm-discovery/command/v1"

// Erros de verificação de assinatura.
var (
	ErrUnsigned     = errors.New("comando sem assinatura")
	ErrUnknownKey   = errors.New("chave de comando desconhecida")
	ErrBadSignature = errors.New("assinatura inválida")
)

// SigningInput devolve os bytes assinados de um comando: contexto + campos do
// envelope, cada um prefixado pelo tamanho (uint32 big-endian), e por fim os
// bytes exatos do payload. O prefixo de tamanho impede ambiguidade entre campos.
func SigningInput(e *Envelope) []byte {
	var b bytes.Buffer
	for _, f := range [][]byte{
		[]byte(signingContext),
		[]byte(e.Type),
		[]byte(strconv.Itoa(e.Proto)),
		[]byte(e.ID),
		[]byte(strconv.FormatInt(e.TS, 10)),
		[]byte(strconv.FormatInt(e.Exp, 10)),
		[]byte(e.Nonce),
		[]byte(e.To),
		[]byte(e.KID),
		e.Payload,
	} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f))) //nolint:gosec // campos são pequenos (limite de mensagem do WS)
		b.Write(n[:])
		b.Write(f)
	}
	return b.Bytes()
}

// KeyID identifica uma chave pública de comando: 16 hex do SHA-256 da chave.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Sign preenche KID e Sig do envelope.
//
// Antes de assinar, o payload é normalizado para a forma exata em que
// encoding/json o escreve no fio (compacto, com escape de HTML). Sem isso, um
// payload montado à mão com espaços mudaria ao ser serializado e a assinatura
// deixaria de bater no agente.
func Sign(priv ed25519.PrivateKey, e *Envelope) error {
	if len(e.Payload) > 0 {
		wire, err := json.Marshal(e.Payload)
		if err != nil {
			return fmt.Errorf("payload inválido: %w", err)
		}
		e.Payload = wire
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	e.KID = KeyID(pub)
	e.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, SigningInput(e)))
	return nil
}

// Verify confere a assinatura do envelope contra as chaves confiáveis (por KID).
// Não verifica validade, nonce nem destinatário: isso é do guard do agente.
func Verify(trusted map[string]ed25519.PublicKey, e *Envelope) error {
	if e.Sig == "" {
		return ErrUnsigned
	}
	pub, ok := trusted[e.KID]
	if !ok {
		return ErrUnknownKey
	}
	sig, err := base64.RawURLEncoding.DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, SigningInput(e), sig) {
		return ErrBadSignature
	}
	return nil
}

// MarshalPublicKeyPEM codifica a chave pública de comando em PEM (PKIX).
func MarshalPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublicKeysPEM lê uma ou mais chaves públicas Ed25519 em PEM e devolve o
// mapa KID → chave. Aceitar várias permite rotação sem parar os agentes.
func ParsePublicKeysPEM(data []byte) (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("chave pública inválida: %w", err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("chave de comando deve ser Ed25519, veio %T", k)
		}
		keys[KeyID(pub)] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("nenhuma chave pública Ed25519 encontrada no PEM")
	}
	return keys, nil
}
