package guard

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Scope é uma entrada de ASM_AGENT_SCOPES (Marco 2, PR 4): uma interface do
// host (física ou VLAN 802.1Q já configurada, ex.: eth0.20) que o agente deve
// varrer e, opcionalmente, a sub-rede a varrer nela no lugar da padrão (a da
// interface, cortada em /24 acima de /22).
type Scope struct {
	Iface  string
	Prefix netip.Prefix // zero = padrão da interface
}

// String devolve a entrada no formato do ambiente ("eth0.20" ou "eth0.20=10.0.20.0/23").
func (s Scope) String() string {
	if s.Prefix.IsValid() {
		return s.Iface + "=" + s.Prefix.String()
	}
	return s.Iface
}

// ParseScopes lê ASM_AGENT_SCOPES: entradas separadas por vírgula ou espaço,
// cada uma "interface" ou "interface=CIDR". Vazio = todas as interfaces do
// host (comportamento padrão). A política local continua mandando: uma
// sub-rede fora de allowed_cidrs ou dentro de denied_cidrs é recusada em
// Resolve.
func ParseScopes(s string) ([]Scope, error) {
	var out []Scope
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		name, cidr, hasCIDR := strings.Cut(f, "=")
		name = strings.TrimSpace(name)
		if !validIfaceName(name) {
			return nil, fmt.Errorf("ASM_AGENT_SCOPES: nome de interface inválido %q", name)
		}
		sc := Scope{Iface: name}
		if hasCIDR {
			p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
			if err != nil || !p.Addr().Is4() {
				return nil, fmt.Errorf("ASM_AGENT_SCOPES: CIDR IPv4 inválido em %q", f)
			}
			sc.Prefix = p.Masked()
		}
		if slices.ContainsFunc(out, func(o Scope) bool { return o.Iface == sc.Iface }) {
			return nil, fmt.Errorf("ASM_AGENT_SCOPES: interface %q repetida", name)
		}
		out = append(out, sc)
	}
	return out, nil
}

// ScopeIfaces devolve os nomes das interfaces de ASM_AGENT_SCOPES (vazio = todas).
func (l LocalPolicy) ScopeIfaces() []string {
	out := make([]string, 0, len(l.Scopes))
	for _, s := range l.Scopes {
		out = append(out, s.Iface)
	}
	return out
}
