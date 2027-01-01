package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
)

const (
	defaultAgentAddr = ":8443"
	defaultDataDir   = "/var/lib/asm-server"
	defaultHTTPSAddr = ":9443"
	defaultWebTLSDir = "/etc/asm-server/tls"
)

// agentConfig vem das variáveis de ambiente do servidor.
type agentConfig struct {
	// ScanIntervalSeconds vem do parâmetro "Intervalo da varredura" (0 = 600).
	ScanIntervalSeconds int
	// Addr do listener TLS de agentes; "off" desliga.
	Addr string
	// DataDir guarda a CA interna (pki/) e a chave de comando (keys/).
	DataDir string
	// CommandKeyFile permite manter a chave de comando fora do DataDir
	// (ex.: Docker secret). Padrão: DataDir/keys/command.key.
	CommandKeyFile string
	// BootstrapDir (modo standalone): onde o servidor publica ca.crt,
	// command.pub, server.pin e um pairing.token para o agente local.
	BootstrapDir string
	// SANs extras do certificado do servidor (DNS ou IP), além de loopback.
	SANs []string
	// CookieSecure: auto | true | false (ASM_COOKIE_SECURE).
	CookieSecure string
	// TrustProxy: IP de origem pelo X-Forwarded-For (ASM_TRUST_PROXY=1).
	TrustProxy bool
	// SupportEmail: contato em Relatar problema (ASM_SUPPORT_EMAIL).
	SupportEmail string
	// HTTPSAddr: listener HTTPS da interface (ASM_HTTPS_ADDR); "off" serve a
	// interface em HTTP puro no ASM_HTTP_ADDR (desenvolvimento ou proxy TLS).
	HTTPSAddr string
	// HTTPSPublicPort: porta HTTPS vista pelo navegador, usada no
	// redirecionamento (ASM_HTTPS_PUBLIC_PORT). Padrão: a de HTTPSAddr.
	HTTPSPublicPort string
	// WebTLSDir: pasta do certificado próprio do cliente (ASM_WEB_TLS_DIR).
	WebTLSDir string
	// Chave mestra que cifra a chave da API da Anthropic no banco:
	// ASM_MASTER_KEY_FILE (Docker secret ou arquivo montado) ou
	// ASM_MASTER_KEY. Sem nenhuma, o servidor cria DataDir/keys/master.key.
	MasterKeyFile string
	MasterKey     string
	// AnthropicKey: ANTHROPIC_API_KEY, usada quando não há chave guardada pela tela.
	AnthropicKey string
	// AnthropicBaseURL troca o endereço da API (ASM_ANTHROPIC_BASE_URL, só para testes).
	AnthropicBaseURL string
	// NVDBaseURL troca o endereço do NVD (ASM_NVD_BASE_URL, só para testes).
	NVDBaseURL string
	// KEVURL troca o endereço do catálogo KEV (ASM_KEV_URL, só para testes).
	KEVURL string
	// CVERecordURL e EPSSURL trocam os endereços dos dados da fila de
	// prioridades (ASM_CVE_RECORD_URL e ASM_EPSS_URL, só para testes).
	CVERecordURL string
	EPSSURL      string
	// AgentPublicURL: endereço wss:// que os agentes remotos usam
	// (ASM_AGENT_PUBLIC_URL). Vazio = wss://<1º ASM_TLS_SANS>:<ASM_AGENT_PUBLIC_PORT>.
	AgentPublicURL string
}

func agentConfigFromEnv(getenv func(string) string) agentConfig {
	c := agentConfig{
		Addr:           getenv("ASM_AGENT_ADDR"),
		DataDir:        getenv("ASM_DATA_DIR"),
		CommandKeyFile: getenv("ASM_COMMAND_KEY_FILE"),
		BootstrapDir:   getenv("ASM_BOOTSTRAP_DIR"),
		CookieSecure:   getenv("ASM_COOKIE_SECURE"),
		TrustProxy:     getenv("ASM_TRUST_PROXY") == "1" || getenv("ASM_TRUST_PROXY") == "true",
		SupportEmail:   getenv("ASM_SUPPORT_EMAIL"),
		HTTPSAddr:      getenv("ASM_HTTPS_ADDR"),
		WebTLSDir:      getenv("ASM_WEB_TLS_DIR"),

		MasterKeyFile:    getenv("ASM_MASTER_KEY_FILE"),
		MasterKey:        getenv("ASM_MASTER_KEY"),
		AnthropicKey:     getenv("ANTHROPIC_API_KEY"),
		AnthropicBaseURL: getenv("ASM_ANTHROPIC_BASE_URL"),
		NVDBaseURL:       getenv("ASM_NVD_BASE_URL"),
		KEVURL:           getenv("ASM_KEV_URL"),
		CVERecordURL:     getenv("ASM_CVE_RECORD_URL"),
		EPSSURL:          getenv("ASM_EPSS_URL"),
	}
	c.AgentPublicURL = agentPublicURL(getenv)
	if c.HTTPSAddr == "" {
		c.HTTPSAddr = defaultHTTPSAddr
	}
	if c.WebTLSDir == "" {
		c.WebTLSDir = defaultWebTLSDir
	}
	c.HTTPSPublicPort = strings.TrimSpace(getenv("ASM_HTTPS_PUBLIC_PORT"))
	if c.HTTPSPublicPort == "" && c.HTTPSAddr != "off" {
		if _, port, err := net.SplitHostPort(c.HTTPSAddr); err == nil {
			c.HTTPSPublicPort = port
		}
	}
	if c.Addr == "" {
		c.Addr = defaultAgentAddr
	}
	if c.DataDir == "" {
		c.DataDir = defaultDataDir
	}
	if c.CommandKeyFile == "" {
		c.CommandKeyFile = filepath.Join(c.DataDir, "keys", "command.key")
	}
	for _, s := range strings.Split(getenv("ASM_TLS_SANS"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.SANs = append(c.SANs, s)
		}
	}
	return c
}

// setupAgents prepara CA, chave de comando, hub e o listener TLS de agentes.
// policySource é a parte do Control que monta a política de cada agente.
type policySource interface {
	SetBasePolicy(p proto.Policy)
	AgentPolicy(ctx context.Context, agentID string, base proto.Policy) proto.Policy
}

// agentPublicURL monta o endereço que vai no .env dos agentes remotos.
func agentPublicURL(getenv func(string) string) string {
	if u := strings.TrimSpace(getenv("ASM_AGENT_PUBLIC_URL")); u != "" {
		if !strings.HasPrefix(u, "wss://") {
			u = "wss://" + strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
		}
		return strings.TrimRight(u, "/")
	}
	host := ""
	for _, s := range strings.Split(getenv("ASM_TLS_SANS"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			host = s
			break
		}
	}
	if host == "" {
		return ""
	}
	port := strings.TrimSpace(getenv("ASM_AGENT_PUBLIC_PORT"))
	if port == "" {
		port = "8443"
	}
	return "wss://" + net.JoinHostPort(host, port)
}

func setupAgents(c agentConfig, sink agents.Sink, logger *slog.Logger) (*agents.Hub, *http.Server, string, error) {
	pkiDir := filepath.Join(c.DataDir, "pki")
	ca, err := crypto.LoadOrCreateCA(pkiDir)
	if err != nil {
		return nil, nil, "", fmt.Errorf("CA interna: %w", err)
	}
	signer, err := crypto.LoadOrCreateCommandKey(c.CommandKeyFile)
	if err != nil {
		return nil, nil, "", fmt.Errorf("chave de comando: %w", err)
	}
	hosts := append([]string{"localhost", "127.0.0.1", "::1"}, c.SANs...)
	serverCert, err := ca.ServerCert(filepath.Join(pkiDir, "server.key"), hosts)
	if err != nil {
		return nil, nil, "", fmt.Errorf("certificado do servidor: %w", err)
	}
	tokens := agents.NewTokens(nil)
	// O token do bootstrap (memória, rede padrão) e os emitidos pela interface
	// em "Adicionar agente" (banco, rede do token).
	redeemers := agents.Redeemers{tokens}
	if r, ok := sink.(agents.Redeemer); ok {
		redeemers = append(redeemers, r)
	}
	opts := agents.Options{
		CA: ca, Signer: signer, Tokens: redeemers, Logger: logger, Sink: sink,
		// Scan ativo: o servidor permite; quem decide é o kill-switch local
		// (active_scan_enabled no policy.yaml do agente, padrão desligado).
		Policy: proto.Policy{ScanIntervalSeconds: cmp.Or(c.ScanIntervalSeconds, 600), ActiveScanEnabled: true},
	}
	// A pausa da varredura automática é por rede: o Control ajusta a política
	// de cada agente e a reenvia quando o interruptor muda.
	if ps, ok := sink.(policySource); ok {
		ps.SetBasePolicy(opts.Policy)
		opts.PolicyFor = ps.AgentPolicy
	}
	hub, err := agents.New(opts)
	if err != nil {
		return nil, nil, "", err
	}

	pin := crypto.SPKIPin(serverCert.Leaf)
	logger.Info("material de confiança dos agentes",
		"server_pin", pin, "command_kid", proto.KeyID(signer.PublicKey()), "sans", hosts)

	if c.BootstrapDir != "" {
		pubPEM, err := proto.MarshalPublicKeyPEM(signer.PublicKey())
		if err != nil {
			return nil, nil, "", err
		}
		files := map[string][]byte{
			"ca.crt":        ca.CertPEM,
			"command.pub":   pubPEM,
			"server.pin":    []byte(pin + "\n"),
			"pairing.token": []byte(tokens.Issue(0) + "\n"),
		}
		for name, data := range files {
			if err := crypto.WritePublicFile(filepath.Join(c.BootstrapDir, name), data); err != nil {
				return nil, nil, "", fmt.Errorf("bootstrap %s: %w", name, err)
			}
		}
		logger.Info("bootstrap do agente local publicado", "dir", c.BootstrapDir)
	}

	srv := &http.Server{
		Addr:              c.Addr,
		Handler:           hub.Handler(),
		TLSConfig:         hub.TLSConfig(serverCert),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
	}
	return hub, srv, pin, nil
}
