// Comando asm-server: API, SPA e hub WebSocket (WSS + mTLS) de agentes.
//
// Uso:
//
//	asm-server [serve]     migra o banco e inicia o servidor HTTP (padrão)
//	asm-server migrate     status | up | down [versão]: migrations do banco (com backup .bak)
//	asm-server admin       create | reset-password: primeiro acesso e recuperação de senha
//	asm-server healthcheck consulta /healthz local; usado pelo HEALTHCHECK do Docker
//	asm-server tls-info    mostra o certificado HTTPS da interface (impressão digital, nomes, validade)
//	asm-server version     imprime versão e commit
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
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
	"github.com/a190468/asm-discovery-docker/server/internal/params"
	"github.com/a190468/asm-discovery-docker/server/internal/vendors"
	"github.com/a190468/asm-discovery-docker/server/internal/webtls"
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
		if err := healthcheck(addr, agentConfigFromEnv(getenv).HTTPSAddr); err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
		return 0
	case "tls-info":
		return runTLSInfo(agentConfigFromEnv(getenv), stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "asm-server %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use serve, migrate, admin, healthcheck, tls-info ou version)\n", cmd)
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
	vend, err := vendors.Open(vendors.Options{Dir: filepath.Join(ac.DataDir, "oui")})
	if err != nil {
		return err
	}
	if vi := vend.Info(); vi.Origin != vendors.OriginEmbedded {
		logger.Info("fabricantes: usando a base atualizada", "origin", vi.Origin, "date", vi.Date, "prefixes", vi.Prefixes)
	}
	engine := inventory.New(db, inventory.Options{Logger: logger, Vendors: vend, RequireScanAuth: true})
	go purgeLoop(ctx, engine, logger)
	auth, err := authz.New(db, nil)
	if err != nil {
		return err
	}
	prm, err := params.Open(ctx, db)
	if err != nil {
		return err
	}
	auth.SetIdle(time.Duration(prm.Get().IdleMinutes) * time.Minute)
	ac.ScanIntervalSeconds = prm.Get().ScanIntervalMinutes * 60
	go vend.RunAuto(ctx, 2*time.Minute, func(res *vendors.Result, runErr error) {
		autoVendorsDone(ctx, engine, auth, vend, res, runErr, logger)
	})
	if has, err := auth.HasUsers(ctx); err == nil && !has {
		logger.Warn("nenhum usuário cadastrado: crie o administrador com scripts/primeiro-acesso.sh " +
			"(ou `asm-server admin create`) antes de entrar na interface web")
	}
	aiSvc := setupAI(db, ac, logger)
	nvd := setupNVD(db, ac, logger)
	analyzer := setupAnalyzer(ctx, db, nvd, aiSvc, auth, logger)
	firmware := setupFirmware(ctx, nvd, ac, engine, analyzer, logger)
	broker := control.NewBroker()
	ctrl := control.New(engine, broker, logger)
	activeScanner := setupActiveScanner(ctx, aiSvc, ctrl, auth, logger)

	var hub *agents.Hub
	var agentSrv *http.Server
	var agentPin string
	if ac.Addr != "off" {
		if hub, agentSrv, agentPin, err = setupAgents(ac, ctrl, logger); err != nil {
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
		Version:       buildinfo.Version,
		Commit:        buildinfo.Commit,
		UI:            webui.FS(),
		Logger:        logger,
		Auth:          auth,
		Inventory:     engine,
		Control:       ctrl,
		Broker:        broker,
		CookieSecure:  ac.CookieSecure,
		TrustProxy:    ac.TrustProxy,
		SupportEmail:  ac.SupportEmail,
		Vendors:       vend,
		AI:            aiSvc,
		Analyzer:      analyzer,
		ActiveScanner: activeScanner,
		Firmware:      firmware,
		Priority:      setupPriority(ctx, db, ac, engine, firmware, logger),
		Params:        prm,
	}
	if hub != nil {
		opts.Agents = hub
		opts.Pairing = &api.PairingConfig{ServerURL: ac.AgentPublicURL, ServerPin: agentPin, Forget: hub.Forget}
		if ac.AgentPublicURL == "" {
			logger.Warn("agentes remotos: sem ASM_AGENT_PUBLIC_URL nem ASM_TLS_SANS, a tela Adicionar agente não " +
				"consegue montar o endereço do servidor")
		}
	}
	httpsOn := ac.HTTPSAddr != "off"
	if !httpsOn && addr == "off" {
		return errors.New("ASM_HTTPS_ADDR e ASM_HTTP_ADDR estão em off: a interface não teria onde escutar")
	}
	if httpsOn {
		// Com HTTPS, o cookie de sessão sempre sai Secure.
		opts.CookieSecure = "true"
	}
	app := api.NewRouter(opts)

	var servers []*http.Server
	errCh := make(chan error, 3)
	if httpsOn {
		certs, err := webtls.New(webTLSOptions(ac, logger))
		if err != nil {
			return err
		}
		if len(ac.SANs) == 0 {
			logger.Warn("ASM_TLS_SANS vazio: o certificado HTTPS só cobre localhost. Ponha no .env o IP e o nome " +
				"deste host (ex.: ASM_TLS_SANS=192.168.0.10,asm.local) e reinicie.")
		}
		go certs.Run(ctx.Done(), certRefreshInterval)
		srv := &http.Server{
			Addr:              ac.HTTPSAddr,
			Handler:           app,
			TLSConfig:         certs.TLSConfig(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		}
		servers = append(servers, srv)
		go func() {
			logger.Info("asm-server iniciado (interface em HTTPS)", "addr", srv.Addr,
				"version", buildinfo.Version, "commit", buildinfo.Commit)
			errCh <- srv.ListenAndServeTLS("", "")
		}()
		if addr != "off" {
			redir := &http.Server{
				Addr:              addr,
				Handler:           redirectToHTTPS(ac.HTTPSPublicPort),
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       30 * time.Second,
			}
			servers = append(servers, redir)
			go func() {
				logger.Info("porta HTTP só redireciona para HTTPS", "addr", redir.Addr, "https_port", ac.HTTPSPublicPort)
				errCh <- redir.ListenAndServe()
			}()
		}
	} else {
		logger.Warn("ASM_HTTPS_ADDR=off: interface em HTTP puro, a senha de login trafega aberta. " +
			"Use só em desenvolvimento ou atrás de um proxy reverso com TLS.")
		srv := &http.Server{
			Addr:              addr,
			Handler:           app,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			logger.Info("asm-server iniciado (interface em HTTP)", "addr", addr,
				"version", buildinfo.Version, "commit", buildinfo.Commit)
			errCh <- srv.ListenAndServe()
		}()
	}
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
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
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
