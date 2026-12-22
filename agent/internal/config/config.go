// Package config lê a configuração do asm-agent a partir de variáveis de ambiente.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/proto"
)

// Valores padrão do modo standalone (servidor no mesmo host).
const (
	DefaultServerURL  = "wss://127.0.0.1:8443/ws/agent"
	DefaultDataDir    = "/var/lib/asm-agent"
	DefaultPolicyFile = "/etc/asm-agent/policy.yaml"
)

// Config é a configuração efetiva do agente.
type Config struct {
	// ServerURL é o endpoint WebSocket de agentes do asm-server. Sempre wss://.
	ServerURL *url.URL
	// DataDir guarda identidade (chave e certificado), buffer e estado.
	DataDir  string
	LogLevel string

	// Confiança no servidor: CA interna (ServerCAFile) e/ou pin da chave pública
	// (ServerPin, "sha256/<base64>"). Pelo menos um é obrigatório.
	ServerCAFile string
	ServerPin    string

	// CommandPubKeyFile: chave(s) Ed25519 que podem assinar comandos (PEM).
	// Vazio = a chave que o servidor entregou no pareamento (agente remoto),
	// guardada em DataDir/identity/command.pub.
	CommandPubKeyFile string

	// Token de pareamento de uso único. Só é lido se o agente ainda não tem
	// certificado. PairingTokenFile tem precedência sobre PairingToken.
	PairingToken     string
	PairingTokenFile string

	// PolicyFile é a política local (somente leitura no container).
	PolicyFile string

	// Scopes vem de ASM_AGENT_SCOPES: interfaces (e sub-redes) que o agente
	// varre. Vazio = todas as interfaces do host.
	Scopes []guard.Scope
}

// FromEnv monta a Config a partir de getenv (normalmente os.Getenv).
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		DataDir:           or(getenv("ASM_DATA_DIR"), DefaultDataDir),
		LogLevel:          or(getenv("ASM_LOG_LEVEL"), "info"),
		ServerCAFile:      getenv("ASM_SERVER_CA_FILE"),
		ServerPin:         getenv("ASM_SERVER_PIN"),
		CommandPubKeyFile: getenv("ASM_COMMAND_PUBKEY_FILE"),
		PairingToken:      getenv("ASM_PAIRING_TOKEN"),
		PairingTokenFile:  getenv("ASM_PAIRING_TOKEN_FILE"),
		PolicyFile:        or(getenv("ASM_POLICY_FILE"), DefaultPolicyFile),
	}
	scopes, err := guard.ParseScopes(getenv("ASM_AGENT_SCOPES"))
	if err != nil {
		return Config{}, err
	}
	c.Scopes = scopes
	u, err := parseServerURL(or(getenv("ASM_SERVER_URL"), DefaultServerURL))
	if err != nil {
		return Config{}, err
	}
	c.ServerURL = u

	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return Config{}, fmt.Errorf("ASM_LOG_LEVEL inválido %q (use debug, info, warn ou error)", c.LogLevel)
	}
	if c.ServerCAFile == "" && c.ServerPin == "" {
		return Config{}, errors.New("defina ASM_SERVER_CA_FILE e/ou ASM_SERVER_PIN: o agente não confia no servidor só pelas CAs do sistema")
	}
	if c.ServerPin != "" && !strings.HasPrefix(c.ServerPin, "sha256/") {
		return Config{}, fmt.Errorf("ASM_SERVER_PIN deve ter o formato sha256/<base64>, veio %q", c.ServerPin)
	}
	return c, nil
}

// EnrollURL é a URL HTTPS de pareamento, no mesmo host:porta do WebSocket.
func (c Config) EnrollURL() string { return c.httpsURL(proto.EnrollPath) }

// RenewURL é a URL HTTPS de renovação do certificado do agente.
func (c Config) RenewURL() string { return c.httpsURL(proto.RenewPath) }

func (c Config) httpsURL(path string) string {
	u := *c.ServerURL
	u.Scheme = "https"
	u.Path = path
	u.RawQuery = ""
	return u.String()
}

// ReadPairingToken devolve o token de pareamento (arquivo ou variável).
func (c Config) ReadPairingToken() (string, error) {
	if c.PairingTokenFile != "" {
		b, err := os.ReadFile(c.PairingTokenFile)
		if err != nil {
			return "", fmt.Errorf("ler ASM_PAIRING_TOKEN_FILE: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if c.PairingToken == "" {
		return "", errors.New("agente sem certificado e sem token de pareamento (ASM_PAIRING_TOKEN ou ASM_PAIRING_TOKEN_FILE)")
	}
	return c.PairingToken, nil
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// parseServerURL aceita apenas wss://: o canal agente ↔ servidor sempre usa TLS,
// inclusive em loopback (mTLS gerado automaticamente no modo standalone).
func parseServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ASM_SERVER_URL inválido: %w", err)
	}
	if u.Scheme != "wss" {
		return nil, fmt.Errorf("ASM_SERVER_URL %q: esquema deve ser wss://", raw)
	}
	if u.Host == "" {
		return nil, errors.New("ASM_SERVER_URL sem host")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = proto.AgentWSPath
	}
	return u, nil
}
