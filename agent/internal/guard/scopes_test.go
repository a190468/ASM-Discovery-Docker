package guard

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseScopes(t *testing.T) {
	sc, err := ParseScopes(" eth0, eth0.20=10.0.20.7/22\teth0.30 ")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range sc {
		got = append(got, s.String())
	}
	if !slices.Equal(got, []string{"eth0", "eth0.20=10.0.20.0/22", "eth0.30"}) {
		t.Fatalf("ParseScopes = %v", got)
	}
	if sc, err := ParseScopes(""); err != nil || len(sc) != 0 {
		t.Fatalf("vazio = %v %v", sc, err)
	}
	for _, bad := range []string{"eth0=abc", "eth0=fe80::/64", "eth0,eth0", "nome com/barra", "=10.0.0.0/24"} {
		if _, err := ParseScopes(bad); err == nil {
			t.Errorf("%q deveria falhar", bad)
		}
	}
}

// A sub-rede de ASM_AGENT_SCOPES respeita a política local e substitui a
// padrão da interface (sem o corte em /24) na varredura sem alvos.
func TestScopesResolve(t *testing.T) {
	connected := func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("192.168.1.0/24")}, nil
	}
	l := LocalPolicy{Scopes: []Scope{{Iface: "eth0", Prefix: netip.MustParsePrefix("10.0.4.0/22")}, {Iface: "eth1"}}}
	e, err := l.Resolve(connected)
	if err != nil {
		t.Fatal(err)
	}
	host := []netip.Prefix{netip.MustParsePrefix("10.0.5.9/16"), netip.MustParsePrefix("192.168.1.2/24")}
	if got := e.DefaultTargets(host); !slices.Equal(got, []string{"10.0.4.0/22", "192.168.1.0/24"}) {
		t.Fatalf("DefaultTargets = %v", got)
	}

	l.DeniedCIDRs = []string{"10.0.6.0/24"}
	if _, err := l.Resolve(connected); err == nil || !strings.Contains(err.Error(), "denied_cidrs") {
		t.Fatalf("sub-rede cruzando denied_cidrs deveria ser recusada: %v", err)
	}
	l.DeniedCIDRs = nil
	l.Scopes = []Scope{{Iface: "eth0", Prefix: netip.MustParsePrefix("172.16.0.0/24")}}
	if _, err := l.Resolve(connected); err == nil || !strings.Contains(err.Error(), "allowed_cidrs") {
		t.Fatalf("sub-rede fora de allowed_cidrs deveria ser recusada: %v", err)
	}
	l.Scopes = []Scope{{Iface: "wlan1"}}
	l.GuestInterfaces = []string{"wlan1"}
	if _, err := l.Resolve(connected); err == nil || !strings.Contains(err.Error(), "guest_interfaces") {
		t.Fatalf("interface de visitantes deveria ser recusada: %v", err)
	}
}
