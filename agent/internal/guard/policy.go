package guard

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"

	"github.com/a190468/asm-discovery-docker/proto"
	"go.yaml.in/yaml/v3"
)

// Valores padrão da política local quando o arquivo não define o campo.
const (
	DefaultMaxTargetsPerCmd   = 1024
	DefaultMaxConcurrentConns = 6 // ARCHITECTURE.md §3.2: ~6 conexões por aparelho
	MaxActiveCheckTimeoutMS   = 10_000
)

// LocalPolicy é a política do cliente, lida de /etc/asm-agent/policy.yaml
// (montado somente leitura). O servidor nunca consegue ampliá-la.
type LocalPolicy struct {
	// AllowedCIDRs: sub-redes que o agente pode tocar. Vazio = sub-redes
	// diretamente conectadas às interfaces do host.
	AllowedCIDRs []string `yaml:"allowed_cidrs"`
	// DeniedCIDRs: exceções dentro das permitidas (ex.: rede de OT).
	DeniedCIDRs        []string `yaml:"denied_cidrs"`
	MaxTargetsPerCmd   int      `yaml:"max_targets_per_cmd"`
	MaxConcurrentConns int      `yaml:"max_concurrent_conns"`
	// AllowedPorts vazio = qualquer porta.
	AllowedPorts []int `yaml:"allowed_ports"`
	// ActiveScanEnabled é o kill-switch do Scan Ativo. Padrão: desligado.
	ActiveScanEnabled bool `yaml:"active_scan_enabled"`
	// InternetLookupEnabled: se o agente pode consultar o IP público na
	// internet (api.ipify.org) quando o ROUTER_CHECK pedir. Padrão: desligado.
	// O servidor não liga isto.
	InternetLookupEnabled bool `yaml:"internet_lookup_enabled"`
	// AllowRemoteUpdate: se o agente aceita UPDATE (ainda não implementado no v1).
	AllowRemoteUpdate bool `yaml:"allow_remote_update"`
	// GuestInterfaces: interfaces do host ligadas na rede de visitantes (ex.:
	// wlan1, eth0.20). Só elas servem ao teste de isolamento, e ficam fora da
	// varredura da rede principal. Vazio = sem teste de isolamento.
	GuestInterfaces []string `yaml:"guest_interfaces"`
	// Scopes vem de ASM_AGENT_SCOPES (ambiente do agente), não do arquivo:
	// limita a varredura a estas interfaces e pode trocar a sub-rede padrão de
	// cada uma. Vazio = todas as interfaces do host.
	Scopes []Scope `yaml:"-"`
}

// LoadLocalPolicy lê o arquivo de política. Arquivo ausente = padrões seguros.
// Campos desconhecidos são erro, para que um erro de digitação no kill-switch não
// passe despercebido.
func LoadLocalPolicy(path string) (LocalPolicy, error) {
	var p LocalPolicy
	data, err := os.ReadFile(path) //nolint:gosec // caminho vem da configuração do operador
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return p, fmt.Errorf("ler política local %s: %w", path, err)
	default:
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
			return p, fmt.Errorf("política local %s inválida: %w", path, err)
		}
	}
	p.MaxTargetsPerCmd = cmp.Or(max(p.MaxTargetsPerCmd, 0), DefaultMaxTargetsPerCmd)
	p.MaxConcurrentConns = cmp.Or(max(p.MaxConcurrentConns, 0), DefaultMaxConcurrentConns)
	for _, name := range p.GuestInterfaces {
		if !validIfaceName(name) {
			return p, fmt.Errorf("política local %s: guest_interfaces: nome de interface inválido %q", path, name)
		}
	}
	return p, nil
}

// validIfaceName aceita nomes de interface do Linux (até 15 caracteres,
// letras, dígitos, ".", "-", "_" e "@" de VLAN não).
func validIfaceName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// HostAddrs é o HostAddrs do pacote sem as interfaces de visitantes.
// Com ASM_AGENT_SCOPES, só as interfaces listadas.
func (l LocalPolicy) HostAddrs() ([]netip.Prefix, error) {
	return hostAddrs(l.GuestInterfaces, l.ScopeIfaces())
}

// ConnectedSubnets é o ConnectedSubnets do pacote sem as interfaces de visitantes.
func (l LocalPolicy) ConnectedSubnets() ([]netip.Prefix, error) {
	ps, err := l.HostAddrs()
	if err != nil {
		return nil, err
	}
	for i, p := range ps {
		ps[i] = p.Masked()
	}
	return ps, nil
}

// Effective é a política em vigor: interseção da local com a do servidor.
type Effective struct {
	Allowed            []netip.Prefix
	Denied             []netip.Prefix
	MaxTargetsPerCmd   int
	MaxConcurrentConns int
	// AllowedPorts nil = qualquer porta.
	AllowedPorts        map[int]bool
	ActiveScanEnabled   bool
	ScanIntervalSeconds int
	// AutoScanPaused: o servidor desligou a varredura automática.
	AutoScanPaused bool
	// InternetLookupEnabled só vem da política local.
	InternetLookupEnabled bool
	// GuestInterfaces só vem da política local.
	GuestInterfaces []string
	// Overrides: sub-redes de ASM_AGENT_SCOPES ("eth0=10.0.0.0/22") que
	// substituem a padrão da interface na varredura sem alvos.
	Overrides []netip.Prefix
}

// ConnectedSubnets lista as sub-redes das interfaces ativas do host, sem
// loopback nem link-local. É o padrão de allowed_cidrs.
func ConnectedSubnets() ([]netip.Prefix, error) {
	ps, err := HostAddrs()
	if err != nil {
		return nil, err
	}
	for i, p := range ps {
		ps[i] = p.Masked()
	}
	return ps, nil
}

// HostAddrs lista os endereços das interfaces ativas do host com o tamanho da
// sub-rede (ex.: 192.168.1.10/24), sem loopback, link-local, multicast nem
// interfaces de container e virtualização local (proto.IsVirtualInterface):
// as pontes do Docker não são a LAN do cliente.
func HostAddrs() ([]netip.Prefix, error) { return hostAddrs(nil, nil) }

// hostAddrs: skip são interfaces ignoradas; only, se não vazio, são as únicas aceitas.
func hostAddrs(skip, only []string) ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || proto.IsVirtualInterface(ifi.Name) || slices.Contains(skip, ifi.Name) ||
			(len(only) > 0 && !slices.Contains(only, ifi.Name)) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		out = append(out, usableAddrs(addrs)...)
	}
	return out, nil
}

func usableAddrs(addrs []net.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		p, err := netip.ParsePrefix(ipn.String())
		if err != nil {
			continue
		}
		ip := p.Addr()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// MaxDefaultBits: numa varredura sem alvos, sub-rede maior que /22 vira só a
// /24 do próprio host (regra do original: "rede maior que /22; varrendo só a
// /24 do Mac").
const MaxDefaultBits = 22

// DefaultTargets escolhe os alvos de um RUN_SCAN sem CIDRs ("Varrer agora"
// antes de o servidor conhecer as sub-redes): as sub-redes IPv4 das
// interfaces do host (cortadas em /24 acima de /22), só as que a política
// efetiva permite inteiras.
//
// As sub-redes de ASM_AGENT_SCOPES (Overrides) entram no lugar da padrão das
// interfaces que elas cruzam.
func (e Effective) DefaultTargets(hostAddrs []netip.Prefix) []string {
	var out []string
	seen := map[netip.Prefix]bool{}
	for _, o := range e.Overrides {
		if seen[o] || e.checkPrefix(o) != nil {
			continue
		}
		seen[o] = true
		out = append(out, o.String())
	}
	for _, a := range hostAddrs {
		if slices.ContainsFunc(e.Overrides, func(o netip.Prefix) bool { return o.Overlaps(a.Masked()) }) {
			continue
		}
		if !a.Addr().Unmap().Is4() {
			continue
		}
		p := a.Masked()
		if p.Bits() < MaxDefaultBits {
			p = netip.PrefixFrom(a.Addr().Unmap(), 24).Masked()
		}
		if seen[p] || e.checkPrefix(p) != nil {
			continue
		}
		seen[p] = true
		out = append(out, p.String())
	}
	return out
}

// Resolve converte a política local na Effective inicial (sem política do servidor).
// connected é usado quando allowed_cidrs está vazio.
func (l LocalPolicy) Resolve(connected func() ([]netip.Prefix, error)) (Effective, error) {
	var e Effective
	var err error
	if len(l.AllowedCIDRs) == 0 {
		if e.Allowed, err = connected(); err != nil {
			return e, fmt.Errorf("listar sub-redes conectadas: %w", err)
		}
	} else if e.Allowed, err = parsePrefixes(l.AllowedCIDRs); err != nil {
		return e, fmt.Errorf("allowed_cidrs: %w", err)
	}
	if e.Denied, err = parsePrefixes(l.DeniedCIDRs); err != nil {
		return e, fmt.Errorf("denied_cidrs: %w", err)
	}
	if len(l.AllowedPorts) > 0 {
		e.AllowedPorts = map[int]bool{}
		for _, port := range l.AllowedPorts {
			if port < 1 || port > 65535 {
				return e, fmt.Errorf("allowed_ports: porta inválida %d", port)
			}
			e.AllowedPorts[port] = true
		}
	}
	e.MaxTargetsPerCmd = cmp.Or(max(l.MaxTargetsPerCmd, 0), DefaultMaxTargetsPerCmd)
	e.MaxConcurrentConns = cmp.Or(max(l.MaxConcurrentConns, 0), DefaultMaxConcurrentConns)
	e.ActiveScanEnabled = l.ActiveScanEnabled
	e.InternetLookupEnabled = l.InternetLookupEnabled
	e.GuestInterfaces = slices.Clone(l.GuestInterfaces)
	for _, sc := range l.Scopes {
		if slices.Contains(l.GuestInterfaces, sc.Iface) {
			return e, fmt.Errorf("ASM_AGENT_SCOPES: %s está em guest_interfaces da política local (rede de visitantes não entra na varredura)", sc.Iface)
		}
		if !sc.Prefix.IsValid() {
			continue
		}
		if err := e.checkPrefix(sc.Prefix); err != nil {
			return e, fmt.Errorf("ASM_AGENT_SCOPES %s recusado pela política local: %w", sc, err)
		}
		e.Overrides = append(e.Overrides, sc.Prefix)
	}
	return e, nil
}

// Intersect aplica a política do servidor sobre a local. O resultado nunca é
// mais permissivo que local em nenhum campo.
func (e Effective) Intersect(s proto.Policy) (Effective, error) {
	local := e
	out := local
	out.ScanIntervalSeconds = s.ScanIntervalSeconds
	out.AutoScanPaused = s.AutoScanPaused

	if len(s.AllowedCIDRs) > 0 {
		srv, err := parsePrefixes(s.AllowedCIDRs)
		if err != nil {
			return local, fmt.Errorf("allowed_cidrs do servidor: %w", err)
		}
		out.Allowed = nil
		for _, a := range local.Allowed {
			for _, b := range srv {
				if p, ok := intersectPrefix(a, b); ok && !slices.Contains(out.Allowed, p) {
					out.Allowed = append(out.Allowed, p)
				}
			}
		}
	}
	if s.MaxTargetsPerCmd > 0 {
		out.MaxTargetsPerCmd = min(local.MaxTargetsPerCmd, s.MaxTargetsPerCmd)
	}
	if s.MaxConcurrentConns > 0 {
		out.MaxConcurrentConns = min(local.MaxConcurrentConns, s.MaxConcurrentConns)
	}
	if len(s.AllowedPorts) > 0 {
		out.AllowedPorts = map[int]bool{}
		for _, port := range s.AllowedPorts {
			if local.AllowedPorts == nil || local.AllowedPorts[port] {
				out.AllowedPorts[port] = true
			}
		}
	}
	out.ActiveScanEnabled = local.ActiveScanEnabled && s.ActiveScanEnabled
	return out, nil
}

// CheckTargets valida as sub-redes de um RUN_SCAN.
func (e Effective) CheckTargets(cidrs []string) error {
	if len(cidrs) == 0 {
		return errors.New("nenhum alvo")
	}
	ps, err := parsePrefixes(cidrs)
	if err != nil {
		return err
	}
	var total uint64
	for _, p := range ps {
		if err := e.checkPrefix(p); err != nil {
			return err
		}
		hostBits := p.Addr().BitLen() - p.Bits()
		if hostBits >= 32 {
			return fmt.Errorf("%s tem endereços demais", p)
		}
		total += 1 << hostBits
	}
	if total > uint64(e.MaxTargetsPerCmd) { //nolint:gosec // MaxTargetsPerCmd > 0 garantido
		return fmt.Errorf("%d alvos excedem max_targets_per_cmd=%d", total, e.MaxTargetsPerCmd)
	}
	return nil
}

// CheckActive valida um EXEC_ACTIVE_CHECK. Retorna errKillSwitch se o Scan
// Ativo estiver desligado.
func (e Effective) CheckActive(c proto.ActiveCheck) error {
	if !e.ActiveScanEnabled {
		return errKillSwitch
	}
	switch c.Check {
	case proto.CheckTCPConnect, proto.CheckBannerGrab, proto.CheckHTTPGet:
	default:
		return fmt.Errorf("check %q fora da lista fixa", c.Check)
	}
	ip, err := netip.ParseAddr(c.Target)
	if err != nil {
		return fmt.Errorf("alvo inválido %q", c.Target)
	}
	if err := e.checkPrefix(netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())); err != nil {
		return err
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("porta inválida %d", c.Port)
	}
	if e.AllowedPorts != nil && !e.AllowedPorts[c.Port] {
		return fmt.Errorf("porta %d fora de allowed_ports", c.Port)
	}
	if c.TimeoutMS < 0 || c.TimeoutMS > MaxActiveCheckTimeoutMS {
		return fmt.Errorf("timeout_ms %d acima do limite local de %d", c.TimeoutMS, MaxActiveCheckTimeoutMS)
	}
	if c.Check == proto.CheckHTTPGet {
		if !slices.Contains(proto.ActiveHTTPPaths, c.Path) {
			return fmt.Errorf("caminho %q fora da lista fixa do agente", c.Path)
		}
		// Impressão crua: a impressora imprimiria a requisição.
		if c.Port == proto.ActiveRawPrintPort {
			return fmt.Errorf("http_get bloqueado na porta %d (impressão crua)", proto.ActiveRawPrintPort)
		}
	} else if c.Path != "" || c.HTTPS {
		return fmt.Errorf("path e https só valem para %s", proto.CheckHTTPGet)
	}
	return nil
}

// CheckProbe valida um PROBE_PORTS: alvos IPv4 dentro de allowed_cidrs e fora
// de denied_cidrs, no máximo max_targets_per_cmd, e portas válidas. Portas fora de
// allowed_ports não recusam o comando: o prober as pula e lista em skipped.
//
// O kill-switch do Scan Ativo não se aplica: a sondagem de portas é a coleta de
// base (roda também pelo scheduler local), não o Scan Ativo guiado pela IA.
func (e Effective) CheckProbe(p proto.ProbePorts) error {
	if p.ProbeID == "" {
		return errors.New("probe_id vazio")
	}
	if len(p.Targets) == 0 {
		return errors.New("nenhum alvo")
	}
	if len(p.Targets) > e.MaxTargetsPerCmd {
		return fmt.Errorf("%d alvos excedem max_targets_per_cmd=%d", len(p.Targets), e.MaxTargetsPerCmd)
	}
	for _, t := range p.Targets {
		ip, err := netip.ParseAddr(t)
		if err != nil || !ip.Unmap().Is4() {
			return fmt.Errorf("alvo inválido %q (só IPv4)", t)
		}
		ip = ip.Unmap()
		if err := e.checkPrefix(netip.PrefixFrom(ip, 32)); err != nil {
			return err
		}
	}
	for _, port := range slices.Concat(p.TCPPorts, p.UDPPorts) {
		if port < 1 || port > 65535 {
			return fmt.Errorf("porta inválida %d", port)
		}
	}
	if !proto.ValidProbeMode(p.Mode) {
		return fmt.Errorf("modo de sondagem desconhecido %q", p.Mode)
	}
	return nil
}

// CheckRouter valida um ROUTER_CHECK: gateway IPv4 dentro de allowed_cidrs e
// fora de denied_cidrs. O kill-switch do Scan Ativo não se aplica: a
// verificação só lê (SSDP, descrição e consultas SOAP de leitura), como a
// sondagem de portas. allowed_ports vale para as portas que o checker toca.
func (e Effective) CheckRouter(r proto.RouterCheck) error {
	if r.CheckID == "" {
		return errors.New("check_id vazio")
	}
	ip, err := netip.ParseAddr(r.GatewayIP)
	if err != nil || !ip.Unmap().Is4() {
		return fmt.Errorf("gateway inválido %q (só IPv4)", r.GatewayIP)
	}
	return e.checkPrefix(netip.PrefixFrom(ip.Unmap(), 32))
}

// MaxRiskTasks limita as checagens de um RISK_CHECK.
const MaxRiskTasks = 4096

var riskChecks = map[string]bool{
	proto.RiskCheckTelnet: true, proto.RiskCheckFTP: true, proto.RiskCheckADB: true, proto.RiskCheckSMB1: true,
	proto.RiskCheckHTTPAdmin: true, proto.RiskCheckTLS: true, proto.RiskCheckSNMPPublic: true, proto.RiskCheckUPnPIGD: true,
}

// CheckRisk valida um RISK_CHECK: checagens da lista fixa, alvos IPv4 dentro
// de allowed_cidrs e fora de denied_cidrs, portas válidas. Portas fora de
// allowed_ports não recusam o comando: a checagem é pulada e listada em
// skipped. O kill-switch do Scan Ativo não se aplica: são as checagens sem
// senha e sem exploit da v0.8.5, não o Scan Ativo guiado pela IA.
func (e Effective) CheckRisk(r proto.RiskCheck) error {
	if r.CheckID == "" {
		return errors.New("check_id vazio")
	}
	if len(r.Tasks) == 0 && !r.PublicIP {
		return errors.New("nenhuma checagem")
	}
	if len(r.Tasks) > MaxRiskTasks {
		return fmt.Errorf("%d checagens excedem o limite de %d", len(r.Tasks), MaxRiskTasks)
	}
	for _, t := range r.Tasks {
		if !riskChecks[t.Check] {
			return fmt.Errorf("checagem %q fora da lista fixa", t.Check)
		}
		ip, err := netip.ParseAddr(t.IP)
		if err != nil || !ip.Unmap().Is4() {
			return fmt.Errorf("alvo inválido %q (só IPv4)", t.IP)
		}
		if err := e.checkPrefix(netip.PrefixFrom(ip.Unmap(), 32)); err != nil {
			return err
		}
		if t.Port < 1 || t.Port > 65535 {
			return fmt.Errorf("porta inválida %d", t.Port)
		}
	}
	return nil
}

// CheckIsolation valida um ISOLATION_TEST: no máximo MaxIsolationTargets alvos IPv4 dentro de
// allowed_cidrs e fora de denied_cidrs (são aparelhos da rede principal) e
// até MaxIsolationPorts portas válidas por alvo. Portas fora de allowed_ports
// são puladas, não recusam. Sem guest_interfaces o comando passa, mas o
// agente não manda nada: responde no_guest_interface, para a tela explicar ao
// técnico como configurar.
func (e Effective) CheckIsolation(t proto.IsolationTest) error {
	if t.TestID == "" {
		return errors.New("test_id vazio")
	}
	if t.DetectOnly {
		if len(t.Targets) > 0 {
			return errors.New("detect_only não leva alvos")
		}
		return nil
	}
	if len(t.Targets) == 0 {
		return errors.New("nenhum alvo")
	}
	if len(t.Targets) > proto.MaxIsolationTargets {
		return fmt.Errorf("%d alvos excedem o limite de %d", len(t.Targets), proto.MaxIsolationTargets)
	}
	for _, tg := range t.Targets {
		ip, err := netip.ParseAddr(tg.IP)
		if err != nil || !ip.Unmap().Is4() {
			return fmt.Errorf("alvo inválido %q (só IPv4)", tg.IP)
		}
		if err := e.checkPrefix(netip.PrefixFrom(ip.Unmap(), 32)); err != nil {
			return err
		}
		if len(tg.Ports) > proto.MaxIsolationPorts {
			return fmt.Errorf("%s: %d portas excedem o limite de %d", tg.IP, len(tg.Ports), proto.MaxIsolationPorts)
		}
		for _, p := range tg.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("porta inválida %d", p)
			}
		}
	}
	return nil
}

// PortAllowed diz se a política deixa tocar a porta (allowed_ports vazio = todas).
func (e Effective) PortAllowed(port int) bool {
	return e.AllowedPorts == nil || e.AllowedPorts[port]
}

func (e Effective) checkPrefix(p netip.Prefix) error {
	inside := false
	for _, a := range e.Allowed {
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			inside = true
			break
		}
	}
	if !inside {
		return fmt.Errorf("%s fora de allowed_cidrs", p)
	}
	for _, d := range e.Denied {
		if d.Overlaps(p) {
			return fmt.Errorf("%s cruza denied_cidrs (%s)", p, d)
		}
	}
	return nil
}

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("CIDR inválido %q", s)
		}
		out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	return out, nil
}

// intersectPrefix: dois prefixos CIDR ou são disjuntos ou um contém o outro.
func intersectPrefix(a, b netip.Prefix) (netip.Prefix, bool) {
	if !a.Overlaps(b) {
		return netip.Prefix{}, false
	}
	if a.Bits() >= b.Bits() {
		return a, true
	}
	return b, true
}
