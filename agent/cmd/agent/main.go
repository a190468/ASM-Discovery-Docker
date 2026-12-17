// Comando asm-agent: coletor de rede L2/L3 que roda no host Linux do cliente.
//
// Neste esqueleto o agente só valida a configuração e fica em execução até receber
// SIGTERM. Transporte WSS, scheduler, buffer e descoberta entram nos PRs seguintes.
//
// Uso:
//
//	asm-agent [run]    inicia o agente (padrão)
//	asm-agent version  imprime versão e commit
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/a190468/asm-discovery-docker/agent/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/agent/internal/config"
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
		logger.Warn("transporte WSS ainda não implementado; o agente fica ocioso até o próximo PR do Marco 1")
		<-ctx.Done()
		logger.Info("encerrando asm-agent")
		return 0
	case "version":
		_, _ = fmt.Fprintf(stdout, "asm-agent %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use run ou version)\n", cmd)
		return 2
	}
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level)) // nível já validado em config.FromEnv
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}
