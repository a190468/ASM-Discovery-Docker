// Comando asm-server: API, SPA e (nos próximos PRs) hub WebSocket de agentes.
//
// Uso:
//
//	asm-server [serve]     inicia o servidor HTTP (padrão)
//	asm-server healthcheck consulta /healthz local; usado pelo HEALTHCHECK do Docker
//	asm-server version     imprime versão e commit
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/api"
	"github.com/a190468/asm-discovery-docker/server/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/server/internal/webui"
)

const defaultAddr = ":8080"

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	addr := getenv("ASM_HTTP_ADDR")
	if addr == "" {
		addr = defaultAddr
	}

	switch cmd {
	case "serve":
		logger := newLogger(stderr, getenv("ASM_LOG_LEVEL"))
		if err := serve(addr, logger); err != nil {
			logger.Error("servidor encerrado com erro", "err", err)
			return 1
		}
		return 0
	case "healthcheck":
		if err := healthcheck(addr); err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
		return 0
	case "version":
		_, _ = fmt.Fprintf(stdout, "asm-server %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use serve, healthcheck ou version)\n", cmd)
		return 2
	}
}

func serve(addr string, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr: addr,
		Handler: api.NewRouter(api.Options{
			Version: buildinfo.Version,
			Commit:  buildinfo.Commit,
			UI:      webui.FS(),
			Logger:  logger,
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("asm-server iniciado", "addr", addr, "version", buildinfo.Version, "commit", buildinfo.Commit)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("encerrando asm-server")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// healthURL converte o endereço de escuta em uma URL de loopback para /healthz.
func healthURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("ASM_HTTP_ADDR inválido %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func healthcheck(addr string) error {
	url, err := healthURL(addr)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url) //nolint:noctx // timeout do client basta para um healthcheck de processo curto
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s devolveu %d", url, resp.StatusCode)
	}
	return nil
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}
