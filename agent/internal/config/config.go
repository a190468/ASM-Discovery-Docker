// Package config lê a configuração do asm-agent a partir de variáveis de ambiente.
//
// Neste esqueleto só existem os campos mínimos. Pareamento, mTLS, pinning e a
// política local (/etc/asm-agent/policy.yaml) entram nos PRs seguintes do Marco 1.
package config

import (
	"errors"
	"fmt"
	"net/url"
)

// Valores padrão do modo standalone (servidor no mesmo host).
const (
	DefaultServerURL = "ws://127.0.0.1:8080/ws/agent"
	DefaultDataDir   = "/var/lib/asm-agent"
)

// Config é a configuração efetiva do agente.
type Config struct {
	// ServerURL é o endpoint WebSocket do asm-server (ws:// só em loopback, wss:// no resto).
	ServerURL *url.URL
	// DataDir guarda o buffer local e o estado do agente.
	DataDir string
	// LogLevel: debug, info, warn ou error.
	LogLevel string
}

// FromEnv monta a Config a partir de getenv (normalmente os.Getenv).
func FromEnv(getenv func(string) string) (Config, error) {
	raw := getenv("ASM_SERVER_URL")
	if raw == "" {
		raw = DefaultServerURL
	}
	u, err := parseServerURL(raw)
	if err != nil {
		return Config{}, err
	}

	dataDir := getenv("ASM_DATA_DIR")
	if dataDir == "" {
		dataDir = DefaultDataDir
	}

	level := getenv("ASM_LOG_LEVEL")
	switch level {
	case "":
		level = "info"
	case "debug", "info", "warn", "error":
	default:
		return Config{}, fmt.Errorf("ASM_LOG_LEVEL inválido %q (use debug, info, warn ou error)", level)
	}

	return Config{ServerURL: u, DataDir: dataDir, LogLevel: level}, nil
}

// parseServerURL aceita wss:// em qualquer host e ws:// apenas em loopback,
// para que o tráfego entre redes nunca saia sem TLS.
func parseServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ASM_SERVER_URL inválido: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("ASM_SERVER_URL sem host")
	}
	switch u.Scheme {
	case "wss":
		return u, nil
	case "ws":
		switch u.Hostname() {
		case "127.0.0.1", "::1", "localhost":
			return u, nil
		}
		return nil, fmt.Errorf("ASM_SERVER_URL %q: ws:// sem TLS só é aceito em loopback; use wss://", raw)
	default:
		return nil, fmt.Errorf("ASM_SERVER_URL %q: esquema deve ser wss:// (ou ws:// em loopback)", raw)
	}
}
