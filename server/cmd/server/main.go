// Comando asm-server: API, SPA e hub WebSocket (WSS + mTLS) de agentes.
//
// Uso:
//
//	asm-server [serve]     migra o banco e inicia o servidor HTTP (padrão)
//	asm-server migrate     status | up | down [versão]: migrations do banco (com backup .bak)
//	asm-server admin       create | reset-password: primeiro acesso e recuperação de senha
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

	// Base de fusos embutida: a imagem distroless pode não ter /usr/share/zoneinfo
	// e o "dia" dos indicadores vem da variável TZ (ex.: America/Sao_Paulo).
	_ "time/tzdata"

	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/api"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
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
		if err := serve(addr, agentConfigFromEnv(getenv), logger); err != nil {
			logger.Error("servidor encerrado com erro", "err", err)
			return 1
		}
		return 0
	case "migrate":
		return runMigrate(args[1:], agentConfigFromEnv(getenv), stdout, stderr)
	case "admin":
		return runAdmin(args[1:], agentConfigFromEnv(getenv), os.Stdin, stdout, stderr)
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
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use serve, migrate, admin, healthcheck ou version)\n", cmd)
		return 2
	}
}

func serve(addr string, ac agentConfig, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := openDB(ctx, ac.DataDir, logger)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	engine := inventory.New(db, inventory.Options{Logger: logger})
	go purgeLoop(ctx, engine, logger)
	auth, err := authz.New(db, nil)
	if err != nil {
		return err
	}
	if has, err := auth.HasUsers(ctx); err == nil && !has {
		logger.Warn("nenhum usuário cadastrado: crie o administrador com scripts/primeiro-acesso.sh " +
			"(ou `asm-server admin create`) antes de entrar na interface web")
	}
	broker := control.NewBroker()
	ctrl := control.New(engine, broker, logger)

	var hub *agents.Hub
	var agentSrv *http.Server
	if ac.Addr != "off" {
		if hub, agentSrv, err = setupAgents(ac, ctrl, logger); err != nil {
			return err
		}
		ctrl.SetHub(hub)
		known, err := engine.KnownAgents(ctx)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(known))
		for _, k := range known {
			ids = append(ids, k.ID)
		}
		go hub.Run(ctx, ids, 0)
	}

	opts := api.Options{
		Version:      buildinfo.Version,
		Commit:       buildinfo.Commit,
		UI:           webui.FS(),
		Logger:       logger,
		Auth:         auth,
		Inventory:    engine,
		Control:      ctrl,
		Broker:       broker,
		CookieSecure: ac.CookieSecure,
		TrustProxy:   ac.TrustProxy,
		SupportEmail: ac.SupportEmail,
	}
	if hub != nil {
		opts.Agents = hub
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           api.NewRouter(opts),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("asm-server iniciado", "addr", addr, "version", buildinfo.Version, "commit", buildinfo.Commit)
		errCh <- srv.ListenAndServe()
	}()
	if agentSrv != nil {
		go func() {
			logger.Info("listener de agentes (WSS + mTLS) iniciado", "addr", agentSrv.Addr)
			errCh <- agentSrv.ListenAndServeTLS("", "")
		}()
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("encerrando asm-server")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	if agentSrv != nil {
		// Shutdown não fecha conexões sequestradas (WebSocket); Close fecha.
		errs = append(errs, agentSrv.Close())
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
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
