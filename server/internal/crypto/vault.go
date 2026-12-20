package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Vault cifra segredos guardados no banco (a chave da API da Anthropic) com
// AES-256-GCM. A chave mestra vem de ASM_MASTER_KEY_FILE, de ASM_MASTER_KEY
// ou, sem nenhuma das duas, de um arquivo que o servidor cria na pasta de
// dados. Protege cópias do banco (um asm.db copiado sozinho não revela o
// segredo), não quem controla o host (ARCHITECTURE.md §6.4).
type Vault struct {
	aead cipher.AEAD
	// Source diz de onde veio a chave mestra: "file", "env" ou "generated".
	Source string
}

// Origens da chave mestra.
const (
	VaultSourceFile      = "file"
	VaultSourceEnv       = "env"
	VaultSourceGenerated = "generated"
)

// minMasterKeyLen é o tamanho mínimo da frase em ASM_MASTER_KEY.
const minMasterKeyLen = 32

// vaultPrefix marca o formato dos valores cifrados (versão 1).
const vaultPrefix = "v1:"

// ErrVaultDecrypt: o valor não abre com esta chave mestra (chave trocada ou
// valor adulterado).
var ErrVaultDecrypt = errors.New("não consegui decifrar: a chave mestra mudou ou o valor foi alterado")

// VaultOptions diz onde procurar a chave mestra.
type VaultOptions struct {
	// KeyFile: ASM_MASTER_KEY_FILE (Docker secret ou arquivo montado).
	KeyFile string
	// Key: ASM_MASTER_KEY (frase com pelo menos 32 caracteres).
	Key string
	// GeneratedFile: onde criar a chave quando nenhuma das duas foi dada.
	// Vazio = sem chave gerada (OpenVault devolve erro).
	GeneratedFile string
}

// OpenVault carrega a chave mestra. A ordem é arquivo, variável e arquivo
// gerado (criado na primeira vez, 0600).
func OpenVault(o VaultOptions) (*Vault, error) {
	var secret []byte
	source := ""
	switch {
	case o.KeyFile != "":
		raw, err := os.ReadFile(o.KeyFile) //nolint:gosec // caminho vem da configuração do operador
		if err != nil {
			return nil, fmt.Errorf("ASM_MASTER_KEY_FILE: %w", err)
		}
		secret, source = []byte(strings.TrimSpace(string(raw))), VaultSourceFile
	case o.Key != "":
		secret, source = []byte(strings.TrimSpace(o.Key)), VaultSourceEnv
	case o.GeneratedFile != "":
		raw, err := os.ReadFile(o.GeneratedFile)
		if errors.Is(err, os.ErrNotExist) {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			raw = []byte(base64.StdEncoding.EncodeToString(b) + "\n")
			if err := writeFile(o.GeneratedFile, raw, 0o600); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		secret, source = []byte(strings.TrimSpace(string(raw))), VaultSourceGenerated
	default:
		return nil, errors.New("sem chave mestra (ASM_MASTER_KEY_FILE ou ASM_MASTER_KEY)")
	}
	if len(secret) < minMasterKeyLen {
		return nil, fmt.Errorf("a chave mestra precisa ter pelo menos %d caracteres", minMasterKeyLen)
	}
	key, err := hkdf.Key(sha256.New, secret, nil, "asm-discovery vault v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead, Source: source}, nil
}

// Seal cifra plain. purpose amarra o valor ao seu uso (dado associado do GCM):
// um valor cifrado para "ai.key" não abre como outra coisa.
func (v *Vault) Seal(purpose string, plain []byte) (string, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := v.aead.Seal(nonce, nonce, plain, []byte(purpose))
	return vaultPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decifra um valor de Seal.
func (v *Vault) Open(purpose, sealed string) ([]byte, error) {
	b64, ok := strings.CutPrefix(sealed, vaultPrefix)
	if !ok {
		return nil, ErrVaultDecrypt
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < v.aead.NonceSize() {
		return nil, ErrVaultDecrypt
	}
	n := v.aead.NonceSize()
	plain, err := v.aead.Open(nil, raw[:n], raw[n:], []byte(purpose))
	if err != nil {
		return nil, ErrVaultDecrypt
	}
	return plain, nil
}
