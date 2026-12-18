package guard

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadLocalPolicyMissingUsesSafeDefaults(t *testing.T) {
	p, err := LoadLocalPolicy(filepath.Join(t.TempDir(), "nao-existe.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if p.ActiveScanEnabled || p.AllowRemoteUpdate || p.InternetLookupEnabled {
		t.Error("padrão deve manter Scan Ativo, auto-update e consulta à internet desligados")
	}
	if p.MaxTargetsPerCmd != DefaultMaxTargetsPerCmd || p.MaxConcurrentConns != DefaultMaxConcurrentConns {
		t.Errorf("limites padrão: %+v", p)
	}
}

func TestLoadLocalPolicyEmptyFile(t *testing.T) {
	if _, err := LoadLocalPolicy(writeFile(t, "# só comentários\n")); err != nil {
		t.Fatal(err)
	}
}

func TestLoadLocalPolicyRejectsUnknownFields(t *testing.T) {
	// Erro de digitação no kill-switch não pode virar "ligado por padrão" em silêncio.
	if _, err := LoadLocalPolicy(writeFile(t, "active_scan_enable: true\n")); err == nil {
		t.Fatal("campo desconhecido deveria falhar")
	}
}

func TestLoadLocalPolicyFull(t *testing.T) {
	p, err := LoadLocalPolicy(writeFile(t, `
allowed_cidrs: [192.168.1.0/24]
denied_cidrs: [192.168.1.0/28]
max_targets_per_cmd: 256
max_concurrent_conns: 4
allowed_ports: [22, 80]
active_scan_enabled: true
internet_lookup_enabled: true
`))
	if err != nil {
		t.Fatal(err)
	}
	eff, err := p.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !eff.ActiveScanEnabled || !eff.InternetLookupEnabled || eff.MaxTargetsPerCmd != 256 || len(eff.AllowedPorts) != 2 {
		t.Fatalf("eff = %+v", eff)
	}
	if err := eff.CheckTargets([]string{"192.168.1.8/29"}); err == nil {
		t.Error("sub-rede negada aceita")
	}
	if err := eff.CheckTargets([]string{"192.168.1.128/25"}); err != nil {
		t.Error(err)
	}
}

func TestResolveDefaultsToConnectedSubnets(t *testing.T) {
	called := false
	eff, err := LocalPolicy{}.Resolve(func() ([]netip.Prefix, error) {
		called = true
		return []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, nil
	})
	if err != nil || !called {
		t.Fatalf("err=%v called=%v", err, called)
	}
	if err := eff.CheckTargets([]string{"192.168.50.0/24"}); err != nil {
		t.Error(err)
	}
}

func TestResolveRejectsInvalid(t *testing.T) {
	for _, p := range []LocalPolicy{
		{AllowedCIDRs: []string{"x"}},
		{AllowedCIDRs: []string{"10.0.0.0/8"}, DeniedCIDRs: []string{"y"}},
		{AllowedCIDRs: []string{"10.0.0.0/8"}, AllowedPorts: []int{0}},
	} {
		if _, err := p.Resolve(nil); err == nil {
			t.Errorf("%+v deveria falhar", p)
		}
	}
}

func TestIntersectCarriesAutoScanPause(t *testing.T) {
	var local Effective
	eff, err := local.Intersect(proto.Policy{ScanIntervalSeconds: 600, AutoScanPaused: true})
	if err != nil || !eff.AutoScanPaused {
		t.Fatalf("pausa não passou: %+v, %v", eff, err)
	}
	eff, err = eff.Intersect(proto.Policy{ScanIntervalSeconds: 600})
	if err != nil || eff.AutoScanPaused {
		t.Fatalf("pausa não saiu: %+v, %v", eff, err)
	}
}

func TestGuestInterfacesAndCheckIsolation(t *testing.T) {
	if _, err := LoadLocalPolicy(writeFile(t, "guest_interfaces: [\"wlan1; rm -rf /\"]\n")); err == nil {
		t.Fatal("nome de interface inválido aceito")
	}
	p, err := LoadLocalPolicy(writeFile(t, "allowed_cidrs: [192.168.1.0/24]\ndenied_cidrs: [192.168.1.0/28]\nguest_interfaces: [wlan1, eth0.20]\n"))
	if err != nil {
		t.Fatal(err)
	}
	eff, err := p.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	ok := proto.IsolationTest{TestID: "i1", Targets: []proto.IsolationTarget{{IP: "192.168.1.30", Ports: []int{80, 443, 9100}}}}
	if err := eff.CheckIsolation(ok); err != nil {
		t.Fatal(err)
	}
	if err := eff.CheckIsolation(proto.IsolationTest{TestID: "i2", DetectOnly: true}); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]proto.IsolationTest{
		"sem id":       {Targets: ok.Targets},
		"sem alvos":    {TestID: "x"},
		"fora":         {TestID: "x", Targets: []proto.IsolationTarget{{IP: "10.0.0.1"}}},
		"negado":       {TestID: "x", Targets: []proto.IsolationTarget{{IP: "192.168.1.5"}}},
		"4 portas":     {TestID: "x", Targets: []proto.IsolationTarget{{IP: "192.168.1.30", Ports: []int{1, 2, 3, 4}}}},
		"porta 0":      {TestID: "x", Targets: []proto.IsolationTarget{{IP: "192.168.1.30", Ports: []int{0}}}},
		"detect+alvos": {TestID: "x", DetectOnly: true, Targets: ok.Targets},
	} {
		if err := eff.CheckIsolation(bad); err == nil {
			t.Errorf("%s: aceito", name)
		}
	}
}
