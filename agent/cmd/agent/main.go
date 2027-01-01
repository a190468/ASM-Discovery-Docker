// Comando asm-agent: coletor de rede L2/L3 que roda no host Linux do cliente.
//
// Ao iniciar, o agente lê a política local, carrega (ou obtém por pareamento) o
// certificado mTLS e abre a sessão WSS outbound com o servidor, reconectando
// sozinho. Comandos só executam depois de passar pelo guard (assinatura +
// política local). RUN_SCAN roda o Discovery Collector (ARP, mDNS, SSDP,
// NetBIOS e WS-Discovery); PROBE_PORTS roda o Controlled Port Prober (94 TCP +
// 10 UDP); ROUTER_CHECK lê o UPnP IGD e o DNS do roteador; RISK_CHECK faz as
// checagens sem senha do Centro de Riscos; EXEC_ACTIVE_CHECK
// ainda é stub.
//
// Uso:
//
//	asm-agent [run]                       inicia o agente (padrão)
//	asm-agent scan <cidr> [...]           varredura única, JSON na saída (validação manual em LAN)
//	asm-agent probe [flags] <ip|cidr> ... sondagem de portas única, JSON na saída
//	asm-agent router [-public-ip] [gw]    verificação do roteador (UPnP, DNS), JSON na saída
//	asm-agent version                     imprime versão e commit
package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/active"
	"github.com/a190468/asm-discovery-docker/agent/internal/buffer"
	"github.com/a190468/asm-discovery-docker/agent/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/agent/internal/commands"
	"github.com/a190468/asm-discovery-docker/agent/internal/config"
	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/agent/internal/identity"
	"github.com/a190468/asm-discovery-docker/agent/internal/isolation"
	"github.com/a190468/asm-discovery-docker/agent/internal/prober"
	"github.com/a190468/asm-discovery-docker/agent/internal/risk"
	"github.com/a190468/asm-discovery-docker/agent/internal/router"
	"github.com/a190468/asm-discovery-docker/agent/internal/scanauth"
	"github.com/a190468/asm-discovery-docker/agent/internal/scheduler"
	"github.com/a190468/asm-discovery-docker/agent/internal/transport"
	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/proto/oui"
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
	case "probe":
		return runProbeOnce(ctx, args[1:], getenv, stdout, stderr)
	case "router":
		return runRouterOnce(ctx, args[1:], getenv, stdout, stderr)
	case "isolation":
		return runIsolationOnce(ctx, args[1:], getenv, stdout, stderr)
	case "active":
		return runActiveOnce(ctx, args[1:], getenv, stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "asm-agent %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "comando desconhecido %q (use run, scan, probe, router, isolation, active ou version)\n", cmd)
		return 2
	}
}

func runAgent(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	local, err := guard.LoadLocalPolicy(cfg.PolicyFile)
	if err != nil {
		return err
	}
	local.Scopes = cfg.Scopes
	eff, err := local.Resolve(local.ConnectedSubnets)
	if err != nil {
		return err
	}
	logger.Info("política local carregada", "file", cfg.PolicyFile, "allowed", eff.Allowed, "denied", eff.Denied,
		"active_scan_enabled", eff.ActiveScanEnabled, "internet_lookup_enabled", eff.InternetLookupEnabled,
		"max_targets_per_cmd", eff.MaxTargetsPerCmd, "scopes", scopeNames(cfg.Scopes))
	for _, sc := range cfg.Scopes {
		if _, err := net.InterfaceByName(sc.Iface); err != nil {
			logger.Warn("ASM_AGENT_SCOPES: interface não existe neste host; nada será varrido nela", "interface", sc.Iface)
		}
	}

	// Com ASM_COMMAND_PUBKEY_FILE, a chave é lida antes do pareamento (erro de
	// configuração aparece já na partida). Sem ele, vem do pareamento.
	if cfg.CommandPubKeyFile != "" {
		if _, err := loadCommandKeys(cfg); err != nil {
			return err
		}
	}

	id, err := ensureIdentity(ctx, cfg, logger)
	if err != nil || id == nil {
		return err // nil, nil = contexto cancelado durante o pareamento
	}
	keys, err := loadCommandKeys(cfg)
	if err != nil {
		return err
	}

	// Até a primeira política desta partida, vale a última escolha do servidor
	// para a varredura automática.
	pause := scheduler.NewPauseFile(cfg.DataDir)
	if eff.AutoScanPaused, err = pause.Load(); err != nil {
		logger.Warn("ler a escolha da varredura automática", "err", err)
	}
	// Nenhuma rede é varrida antes de alguém autorizar na interface.
	gate, err := scanauth.Open(scanauth.Options{Dir: cfg.DataDir, Logger: logger,
		Detect: detectNetworks(local, func() []string {
			addrs, err := local.HostAddrs()
			if err != nil {
				return nil
			}
			return eff.DefaultTargets(addrs)
		})})
	if err != nil {
		return err
	}
	tracker := &scheduler.Tracker{}
	g, err := guard.New(guard.Options{Keys: keys, AgentID: id.AgentID, Local: eff, HostAddrs: local.HostAddrs, Gate: gate,
		OnPolicy: func(p *proto.Policy) {
			gained, err := gate.Apply(p.ScanAuth)
			if err != nil {
				logger.Warn("gravar as redes autorizadas", "err", err)
			}
			if gained && !p.AutoScanPaused {
				tracker.RunNow()
			}
		}})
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
	collector := discovery.New(discovery.Options{Net: discovery.SystemNet{Skip: local.GuestInterfaces, Only: local.ScopeIfaces()}, OUI: ouiDB, Logger: logger})
	catalog, err := prober.DefaultCatalog()
	if err != nil {
		return err
	}
	probeState, err := prober.OpenSQLiteState(filepath.Join(cfg.DataDir, prober.StateFileName), time.Now())
	if err != nil {
		return err
	}
	defer func() { _ = probeState.Close() }()
	portProber, err := prober.New(prober.Options{Catalog: catalog, State: probeState, Logger: logger, ARPTable: arpMACs})
	if err != nil {
		return err
	}
	logger.Info("catálogo de portas carregado", "version", catalog.Version, "tcp", len(catalog.TCP), "udp", len(catalog.UDP))
	routerChecker := router.New(router.Options{Logger: logger})
	runner := &commands.Runner{Scanner: collector, AuthChecked: true, Prober: portProber, Policy: g.Effective,
		Router: routerChecker, Risk: risk.New(risk.Options{}), PublicIP: routerChecker.PublicIP,
		Isolation: &isolation.Tester{Net: isolation.SystemNet{}}, Active: &active.Checker{}}
	// O Tracker envolve o Runner: comandos do servidor e varreduras automáticas
	// contam como atividade do agente.
	tracker.Exec = runner
	tracker.OnPolicy = func(p *proto.Policy) {
		if err := pause.Save(p.AutoScanPaused); err != nil {
			logger.Warn("gravar a escolha da varredura automática", "err", err)
		}
	}

	tlsCfg, err := transport.TLSConfig(cfg.ServerCAFile, cfg.ServerPin, nil)
	if err != nil {
		return err
	}
	// O certificado vem do Keeper a cada conexão: o renovado entra em uso na
	// próxima, sem reiniciar o agente nem derrubar a sessão aberta.
	keeper := identity.NewKeeper(id, identity.KeeperOptions{
		Dir: filepath.Join(cfg.DataDir, "identity"), URL: cfg.RenewURL(), TLS: tlsCfg, Logger: logger})
	tlsCfg.GetClientCertificate = keeper.ClientCertificate
	go keeper.Run(ctx)
	client := transport.New(transport.Options{
		URL:          cfg.ServerURL.String(),
		TLS:          tlsCfg,
		AgentID:      id.AgentID,
		AgentVersion: buildinfo.Version,
		Guard:        g,
		Buffer:       buf,
		Exec:         tracker,
		Logger:       logger,
		Status: func() (string, time.Time, time.Duration, bool) {
			st := tracker.Status()
			return st.Activity, st.NextScanAt, st.Interval, st.Paused
		},
		Networks: gate.Networks,
	})
	go gate.Watch(ctx, func() { client.SendStatus(ctx) })
	runner.Progress = func(p proto.ProbeProgress) { client.Notify(ctx, proto.TypeProbeProgress, p) }
	tracker.OnChange = func(scheduler.Status) { client.SendStatus(ctx) }
	go scheduler.Run(ctx, scheduler.Options{
		Tracker: tracker,
		Interval: func() time.Duration {
			return time.Duration(g.Effective().ScanIntervalSeconds) * time.Second
		},
		Paused: func() bool { return g.Effective().AutoScanPaused },
		Targets: func() []string {
			addrs, err := local.HostAddrs()
			if err != nil {
				logger.Warn("varredura automática: listar interfaces", "err", err)
				return nil
			}
			return gate.Filter(g.Effective().DefaultTargets(addrs))
		},
		Emit:   client.Emit,
		Logger: logger,
	})
	return client.Run(ctx)
}

// detectNetworks reconhece as redes do host que a política local deixa varrer.
func detectNetworks(local guard.LocalPolicy, targets func() []string) func(context.Context) ([]proto.LocalNetwork, error) {
	sys := discovery.SystemNet{Skip: local.GuestInterfaces, Only: local.ScopeIfaces()}
	return func(ctx context.Context) ([]proto.LocalNetwork, error) {
		nets, err := discovery.LocalNetworks(ctx, sys)
		if err != nil {
			return nil, err
		}
		allowed := targets()
		return slices.DeleteFunc(nets, func(n proto.LocalNetwork) bool {
			return !slices.ContainsFunc(allowed, func(t string) bool { return scanauth.Overlaps(n.Subnet, t) })
		}), nil
	}
}

// runScanOnce roda o Discovery Collector uma vez, sem servidor, respeitando a
// política local (os alvos passam pelo mesmo CheckTargets de um RUN_SCAN). Serve
// para o checklist manual em LAN real (docs/discovery-lan-checklist.md).
func runScanOnce(ctx context.Context, cidrs []string, getenv func(string) string, stdout, stderr io.Writer) int {
	logger := newLogger(stderr, "info")
	local, err := loadLocalPolicy(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(local.ConnectedSubnets)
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
	res, err := discovery.New(discovery.Options{Net: discovery.SystemNet{Skip: local.GuestInterfaces, Only: local.ScopeIfaces()}, OUI: db, Logger: logger}).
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

// runProbeOnce roda o Controlled Port Prober uma vez, sem servidor, com os
// mesmos limites de um PROBE_PORTS (alvos e allowed_ports da política local,
// max_concurrent_conns por aparelho). Aceita IPs e CIDRs. O estado UDP fica em
// -state (padrão: $ASM_DATA_DIR/probe_state.db se ASM_DATA_DIR existir, senão em
// memória; ASM_DATA_DIR tem como padrão o volume do agente), para testar a regra
// das 2 falhas rodando o comando várias vezes.
func runProbeOnce(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tcpList := fs.String("tcp", "", "portas TCP do catálogo, separadas por vírgula (padrão: as do modo)")
	udpList := fs.String("udp", "", "portas UDP do catálogo, separadas por vírgula (padrão: as do modo)")
	mode := fs.String("mode", proto.ProbeModeQuick, "modo: quick (94 TCP + 10 UDP), standard (247 + 14) ou deep (standard + TCP 1-1024)")
	statePath := fs.String("state", "", "arquivo SQLite do estado UDP (vazio = $ASM_DATA_DIR/probe_state.db, se o diretório existir, ou memória)")
	list := fs.Bool("list", false, "só lista o catálogo e sai")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "uso: asm-agent probe [-mode quick|standard|deep] [-tcp 22,80] [-udp 161] [-state arquivo] <ip|cidr> ...")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	catalog, err := prober.DefaultCatalog()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	if *list {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if enc.Encode(catalog) != nil {
			return 1
		}
		return 0
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	tcpPorts, err1 := parsePorts(*tcpList)
	udpPorts, err2 := parsePorts(*udpList)
	if err := errors.Join(err1, err2); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	targets, err := expandTargets(fs.Args())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	logger := newLogger(stderr, "info")
	local, err := loadLocalPolicy(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(local.ConnectedSubnets)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	cmd := proto.ProbePorts{ProbeID: proto.NewID("probe"), Targets: targets, TCPPorts: tcpPorts, UDPPorts: udpPorts, Mode: *mode}
	if err := eff.CheckProbe(cmd); err != nil {
		_, _ = fmt.Fprintln(stderr, "alvos recusados pela política local:", err)
		return 2
	}

	var state prober.StateStore = prober.NewMemoryState()
	path := *statePath
	if dir := cmp.Or(getenv("ASM_DATA_DIR"), config.DefaultDataDir); path == "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			path = filepath.Join(dir, prober.StateFileName)
		}
	}
	if path != "" {
		st, err := prober.OpenSQLiteState(path, time.Now())
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		defer func() { _ = st.Close() }()
		state = st
		logger.Info("estado UDP persistente", "file", path)
	}
	p, err := prober.New(prober.Options{Catalog: catalog, State: state, Logger: logger, ARPTable: arpMACs})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	runner := &commands.Runner{Prober: p, Policy: func() guard.Effective { return eff },
		Progress: func(pp proto.ProbeProgress) {
			logger.Info("andamento", "done", pp.Done, "total", pp.Total, "open", pp.Open)
		}}
	res, err := runner.Execute(ctx, "cli", &cmd)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sondagem falhou:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res.Data); err != nil {
		return 1
	}
	return 0
}

// arpMACs lê o cache ARP do kernel (IP → MAC), a chave do estado UDP por aparelho.
func arpMACs() (map[netip.Addr]string, error) {
	entries, err := discovery.SystemNet{}.ARPTable()
	if err != nil {
		return nil, err
	}
	m := make(map[netip.Addr]string, len(entries))
	for _, e := range entries {
		m[e.IP] = e.MAC.String()
	}
	return m, nil
}

func parsePorts(s string) ([]int, error) {
	var out []int
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("porta inválida %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// expandTargets aceita IPs e CIDRs IPv4. O teto de alvos é o max_targets_per_cmd
// da política, conferido depois em CheckProbe; aqui só se evita expandir um /8.
func expandTargets(args []string) ([]string, error) {
	const hardMax = 1 << 16
	var out []string
	for _, a := range args {
		if !strings.Contains(a, "/") {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				return nil, fmt.Errorf("alvo inválido %q", a)
			}
			out = append(out, ip.String())
			continue
		}
		p, err := netip.ParsePrefix(a)
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("CIDR inválido %q (só IPv4)", a)
		}
		p = p.Masked()
		if p.Bits() < 16 {
			return nil, fmt.Errorf("%s tem endereços demais", p)
		}
		first, last := p.Addr(), lastAddr(p)
		for ip := first; p.Contains(ip); ip = ip.Next() {
			// Em /31 e /32 todos os endereços são hosts; nos demais, pula rede e broadcast.
			if p.Bits() < 31 && (ip == first || ip == last) {
				continue
			}
			out = append(out, ip.String())
			if len(out) > hardMax {
				return nil, errors.New("alvos demais")
			}
		}
	}
	return out, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])|(uint32(1)<<(32-p.Bits())-1))
	return netip.AddrFrom4(a)
}

// loadCommandKeys lê a chave de comando do arquivo configurado ou, sem ele, a
// que o servidor entregou no pareamento.
func loadCommandKeys(cfg config.Config) (map[string]ed25519.PublicKey, error) {
	path := cfg.CommandPubKeyFile
	if path == "" {
		path = filepath.Join(cfg.DataDir, "identity", identity.CommandPubFile)
	}
	pubPEM, err := os.ReadFile(path) //nolint:gosec // caminho vem da configuração do operador
	if errors.Is(err, os.ErrNotExist) && cfg.CommandPubKeyFile == "" {
		return nil, errors.New("sem chave de comando: defina ASM_COMMAND_PUBKEY_FILE ou pareie de novo com um servidor " +
			"que entregue a chave (apague o volume de dados do agente e use um token novo)")
	}
	if err != nil {
		return nil, fmt.Errorf("ler chave de comando: %w", err)
	}
	keys, err := proto.ParsePublicKeysPEM(pubPEM)
	if err != nil {
		return nil, fmt.Errorf("chave de comando: %w", err)
	}
	return keys, nil
}

// ensureIdentity carrega o certificado do agente ou faz o pareamento, tentando
// de novo enquanto o servidor não responder.
func ensureIdentity(ctx context.Context, cfg config.Config, logger *slog.Logger) (*identity.Identity, error) {
	dir := filepath.Join(cfg.DataDir, "identity")
	id, err := identity.Load(dir)
	if err == nil {
		logger.Info("identidade carregada", "agent_id", id.AgentID, "cert_not_after", id.NotAfter)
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

// runRouterOnce roda um ROUTER_CHECK local (validação manual em LAN). Sem
// gateway, usa a rota padrão de menor métrica. A política local vale como no
// agente: gateway dentro de allowed_cidrs, allowed_ports e, para -public-ip,
// internet_lookup_enabled.
func runRouterOnce(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("router", flag.ContinueOnError)
	fs.SetOutput(stderr)
	publicIP := fs.Bool("public-ip", false, "consultar o IP público (api.ipify.org), se a política local permitir")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	gw := fs.Arg(0)
	if gw == "" {
		routes, err := discovery.SystemNet{}.DefaultRoutes()
		if err != nil || len(routes) == 0 {
			_, _ = fmt.Fprintln(stderr, "informe o gateway: rota padrão não encontrada", err)
			return 2
		}
		best := routes[0]
		for _, r := range routes[1:] {
			if r.Metric < best.Metric {
				best = r
			}
		}
		gw = best.Gateway.String()
	}
	logger := newLogger(stderr, "info")
	local, err := loadLocalPolicy(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(local.ConnectedSubnets)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	cmd := proto.RouterCheck{CheckID: proto.NewID("rtr"), GatewayIP: gw, PublicIP: *publicIP}
	if err := eff.CheckRouter(cmd); err != nil {
		_, _ = fmt.Fprintln(stderr, "gateway recusado pela política local:", err)
		return 2
	}
	runner := &commands.Runner{Router: router.New(router.Options{Logger: logger}), Policy: func() guard.Effective { return eff }}
	res, err := runner.Execute(ctx, "cli", &cmd)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verificação falhou:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res.Data); err != nil {
		return 1
	}
	return 0
}

// runIsolationOnce roda o teste de isolamento pela interface de visitantes da
// política local, sem servidor. Alvos: IP ou IP:porta,porta (até 3 portas).
// Sem alvos, só mostra onde a interface está (detect_only).
func runIsolationOnce(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("isolation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	local, err := loadLocalPolicy(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(local.ConnectedSubnets)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	cmd := proto.IsolationTest{TestID: proto.NewID("iso"), DetectOnly: fs.NArg() == 0}
	for _, a := range fs.Args() {
		ip, ports, _ := strings.Cut(a, ":")
		t := proto.IsolationTarget{IP: ip}
		for _, p := range strings.Split(ports, ",") {
			if p == "" {
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "porta inválida em %q\n", a)
				return 2
			}
			t.Ports = append(t.Ports, n)
		}
		cmd.Targets = append(cmd.Targets, t)
	}
	if err := eff.CheckIsolation(cmd); err != nil {
		_, _ = fmt.Fprintln(stderr, "teste recusado pela política local:", err)
		return 2
	}
	runner := &commands.Runner{Isolation: &isolation.Tester{Net: isolation.SystemNet{}}, Policy: func() guard.Effective { return eff }}
	res, err := runner.Execute(ctx, "cli", &cmd)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "teste falhou:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res.Data); err != nil {
		return 1
	}
	return 0
}

// runActiveOnce roda uma verificação do Scan Ativo sem servidor, sob a mesma
// política local (kill-switch active_scan_enabled, allowed_cidrs,
// allowed_ports, lista de caminhos, 9100). Para a validação na LAN:
//
//	asm-agent active [-https] <ip> <tcp_connect|banner_grab|http_get> <porta> [caminho]
func runActiveOnce(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("active", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useTLS := fs.Bool("https", false, "http_get por https (aceita certificado autoassinado)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 3 || fs.NArg() > 4 {
		_, _ = fmt.Fprintln(stderr, "uso: asm-agent active [-https] <ip> <tcp_connect|banner_grab|http_get> <porta> [caminho]")
		return 2
	}
	port, err := strconv.Atoi(fs.Arg(2))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "porta inválida %q\n", fs.Arg(2))
		return 2
	}
	cmd := proto.ActiveCheck{Target: fs.Arg(0), Check: fs.Arg(1), Port: port, HTTPS: *useTLS}
	if cmd.Check == proto.CheckHTTPGet {
		cmd.Path = cmp.Or(fs.Arg(3), "/")
	}
	local, err := loadLocalPolicy(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	eff, err := local.Resolve(local.ConnectedSubnets)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if err := eff.CheckActive(cmd); err != nil {
		_, _ = fmt.Fprintln(stderr, "verificação recusada pela política local:", err)
		return 2
	}
	runner := &commands.Runner{Active: &active.Checker{}}
	res, err := runner.Execute(ctx, "cli", &cmd)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verificação falhou:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res.Data); err != nil {
		return 1
	}
	return 0
}

// loadLocalPolicy lê a política local dos comandos de linha (scan, probe…),
// com ASM_AGENT_SCOPES como no agente.
func loadLocalPolicy(getenv func(string) string) (guard.LocalPolicy, error) {
	local, err := guard.LoadLocalPolicy(cmp.Or(getenv("ASM_POLICY_FILE"), config.DefaultPolicyFile))
	if err != nil {
		return local, err
	}
	local.Scopes, err = guard.ParseScopes(getenv("ASM_AGENT_SCOPES"))
	return local, err
}

// scopeNames formata ASM_AGENT_SCOPES para o log ("todas" quando vazio).
func scopeNames(sc []guard.Scope) string {
	if len(sc) == 0 {
		return "todas as interfaces"
	}
	out := make([]string, len(sc))
	for i, s := range sc {
		out[i] = s.String()
	}
	return strings.Join(out, ",")
}
