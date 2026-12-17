// Comando asm-agent: coletor de rede L2/L3 que roda no host Linux do cliente.
//
// Ao iniciar, o agente lê a política local, carrega (ou obtém por pareamento) o
// certificado mTLS e abre a sessão WSS outbound com o servidor, reconectando
// sozinho. Comandos só executam depois de passar pelo guard (assinatura +
// política local). RUN_SCAN roda o Discovery Collector (ARP, mDNS, SSDP,
// NetBIOS e WS-Discovery); EXEC_ACTIVE_CHECK ainda é stub.
//
// Uso:
//
//	asm-agent [run]               inicia o agente (padrão)
//	asm-agent scan <cidr> [...]   varredura única, JSON na saída (validação manual em LAN)
//	asm-agent version             imprime versão e commit
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/buffer"
	"github.com/a190468/asm-discovery-docker/agent/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/agent/internal/commands"
	"github.com/a190468/asm-discovery-docker/agent/internal/config"
	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/agent/internal/discovery/oui"
	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/agent/internal/identity"
	"github.com/a190468/asm-discovery-docker/agent/internal/transport"
	"github.com/a190468/asm-discovery-docker/proto"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}

	switch cmd {
	case "run":
		cfg, err := config.FromEnv(getenv)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "configuração inválida:", err)
			return 2
		}
		logger := newLogger(stderr, cfg.LogLevel)
		logger.Info("asm-agent iniciado",
			"version", buildinfo.Version,
			"commit", buildinfo.Commit,
			"server_url", cfg.ServerURL.Redacted(),
			"data_dir", cfg.DataDir,
		)
		if err := runAgent(ctx, cfg, logger); err != nil {
			logger.Error("asm-agent encerrado com erro", "err", err)
			return 1
		}
		logger.Info("encerrando asm-agent")
		return 0
	case "scan":
		return runScanOnce(ctx, args[1:], getenv, stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "asm-agent %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use run, scan ou version)\n", cmd)
		return 2
	}
}

func runAgent(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	local, err := guard.LoadLocalPolicy(cfg.PolicyFile)
	if err != nil {
		return err
	}
	eff, err := local.Resolve(guard.ConnectedSubnets)
	if err != nil {
		return err
	}
	logger.Info("política local carregada", "file", cfg.PolicyFile, "allowed", eff.Allowed, "denied", eff.Denied,
		"active_scan_enabled", eff.ActiveScanEnabled, "max_targets_per_cmd", eff.MaxTargetsPerCmd)

	pubPEM, err := os.ReadFile(cfg.CommandPubKeyFile)
	if err != nil {
		return fmt.Errorf("ler chave de comando: %w", err)
	}
	keys, err := proto.ParsePublicKeysPEM(pubPEM)
	if err != nil {
		return fmt.Errorf("chave de comando: %w", err)
	}

	id, err := ensureIdentity(ctx, cfg, logger)
	if err != nil || id == nil {
		return err // nil, nil = contexto cancelado durante o pareamento
	}

	g, err := guard.New(guard.Options{Keys: keys, AgentID: id.AgentID, Local: eff})
	if err != nil {
		return err
	}
	buf, err := buffer.Open(filepath.Join(cfg.DataDir, buffer.FileName), buffer.Options{})
	if err != nil {
		return err
	}
	defer func() { _ = buf.Close() }()
	ouiDB, err := oui.Default()
	if err != nil {
		return err
	}
	logger.Info("base OUI carregada", "prefixes", ouiDB.Len())
	collector := discovery.New(discovery.Options{Net: discovery.SystemNet{}, OUI: ouiDB, Logger: logger})

	tlsCfg, err := transport.TLSConfig(cfg.ServerCAFile, cfg.ServerPin, &id.Cert)
	if err != nil {
		return err
	}
	client := transport.New(transport.Options{
		URL:          cfg.ServerURL.String(),
		TLS:          tlsCfg,
		AgentID:      id.AgentID,
		AgentVersion: buildinfo.Version,
		Guard:        g,
		Buffer:       buf,
		Exec:         commands.Runner{Scanner: collector},
		Logger:       logger,
	})
	return client.Run(ctx)
}

// runScanOnce roda o Discovery Collector uma vez, sem servidor, respeitando a
// política local (os alvos passam pelo mesmo CheckTargets de um RUN_SCAN). Serve
// para o checklist manual em LAN real (docs/discovery-lan-checklist.md).
func runScanOnce(ctx context.Context, cidrs []string, getenv func(string) string, stdout, stderr io.Writer) int {
	logger := newLogger(stderr, "info")
	local, err := guard.LoadLocalPolicy(cmp.Or(getenv("ASM_POLICY_FILE"), config.DefaultPolicyFile))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(guard.ConnectedSubnets)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if len(cidrs) == 0 {
		for _, p := range eff.Allowed {
			cidrs = append(cidrs, p.String())
		}
	}
	if err := eff.CheckTargets(cidrs); err != nil {
		_, _ = fmt.Fprintln(stderr, "alvos recusados pela política local:", err)
		return 2
	}
	db, err := oui.Default()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	res, err := discovery.New(discovery.Options{Net: discovery.SystemNet{}, OUI: db, Logger: logger}).
		Scan(ctx, proto.NewID("scan"), cidrs)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "varredura falhou:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		return 1
	}
	return 0
}

// ensureIdentity carrega o certificado do agente ou faz o pareamento, tentando
// de novo enquanto o servidor não responder.
func ensureIdentity(ctx context.Context, cfg config.Config, logger *slog.Logger) (*identity.Identity, error) {
	dir := filepath.Join(cfg.DataDir, "identity")
	id, err := identity.Load(dir)
	if err == nil {
		logger.Info("identidade carregada", "agent_id", id.AgentID, "cert_not_after", id.NotAfter)
		if time.Until(id.NotAfter) < 30*24*time.Hour {
			logger.Warn("certificado do agente vence em menos de 30 dias; renovação automática ainda não implementada")
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	token, err := cfg.ReadPairingToken()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := transport.TLSConfig(cfg.ServerCAFile, cfg.ServerPin, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	backoff := time.Second
	for {
		id, err := identity.Enroll(ctx, client, cfg.EnrollURL(), token, buildinfo.Version, dir)
		if err == nil {
			logger.Info("agente pareado com o servidor", "agent_id", id.AgentID)
			return id, nil
		}
		var ee *identity.EnrollError
		if errors.As(err, &ee) && ee.Status < 500 {
			// Token recusado não melhora com retry: precisa de token novo.
			return nil, err
		}
		logger.Warn("pareamento falhou; tentando de novo", "err", err, "retry_in", backoff.String())
		select {
		case <-ctx.Done():
			return nil, nil
		case <-time.After(backoff + time.Duration(rand.Int64N(int64(backoff/5)+1))): //nolint:gosec // jitter
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level)) // nível já validado em config.FromEnv
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}
