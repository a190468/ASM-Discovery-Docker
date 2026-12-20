package guard

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Testes de contrato do lado do agente (DoD: comando sem assinatura ou com
// assinatura inválida é rejeitado).

const agentID = "agt_teste"

var (
	cmdKey   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	otherKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	t0       = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
)

func trusted() map[string]ed25519.PublicKey {
	pub := cmdKey.Public().(ed25519.PublicKey)
	return map[string]ed25519.PublicKey{proto.KeyID(pub): pub}
}

func localPolicy(t *testing.T, active bool) Effective {
	t.Helper()
	eff, err := LocalPolicy{
		AllowedCIDRs:       []string{"192.168.0.0/24", "10.10.0.0/16"},
		DeniedCIDRs:        []string{"10.10.99.0/24"},
		MaxTargetsPerCmd:   1024,
		MaxConcurrentConns: 6,
		ActiveScanEnabled:  active,
	}.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return eff
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newGuard(t *testing.T, active bool) (*Guard, *clock) {
	t.Helper()
	c := &clock{t: t0}
	g, err := New(Options{Keys: trusted(), AgentID: agentID, Local: localPolicy(t, active), Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	g.SetProto(1)
	return g, c
}

func command(t *testing.T, typ string, payload any, key ed25519.PrivateKey, mut ...func(*proto.Envelope)) *proto.Envelope {
	t.Helper()
	e, err := proto.NewCommand(typ, 1, agentID, t0, time.Minute, payload)
	if err != nil {
		t.Fatal(err)
	}
	if key != nil {
		if err := proto.Sign(key, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range mut {
		m(e)
	}
	return e
}

func resign(e *proto.Envelope) { _ = proto.Sign(cmdKey, e) }

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var r *Rejection
	if !errors.As(err, &r) {
		t.Fatalf("erro = %v, quer Rejection %s", err, code)
	}
	if r.Code != code {
		t.Fatalf("código = %s (%s), quer %s", r.Code, r.Reason, code)
	}
}

func TestContractGuardRejects(t *testing.T) {
	scan := proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/24"}}
	tests := []struct {
		name string
		env  func(t *testing.T) *proto.Envelope
		code string
	}{
		{"sem assinatura", func(t *testing.T) *proto.Envelope { return command(t, proto.TypeRunScan, scan, nil) }, proto.RejectUnsigned},
		{"chave não confiável", func(t *testing.T) *proto.Envelope { return command(t, proto.TypeRunScan, scan, otherKey) }, proto.RejectUnknownKey},
		{"assinatura de outra chave com kid confiável", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, scan, otherKey, func(e *proto.Envelope) {
				e.KID = proto.KeyID(cmdKey.Public().(ed25519.PublicKey))
			})
		}, proto.RejectBadSignature},
		{"payload adulterado após assinar", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, scan, cmdKey, func(e *proto.Envelope) {
				e.Payload = json.RawMessage(`{"scan_id":"s1","cidrs":["0.0.0.0/0"]}`)
			})
		}, proto.RejectBadSignature},
		{"tipo desconhecido", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) { e.Type = "SHELL"; resign(e) })
		}, proto.RejectUnknownType},
		{"tipo não-comando", func(t *testing.T) *proto.Envelope {
			return &proto.Envelope{Type: proto.TypeHelloAck, Proto: 1}
		}, proto.RejectUnknownType},
		{"outro agente", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) { e.To = "agt_outro"; resign(e) })
		}, proto.RejectWrongAgent},
		{"versão de protocolo diferente da sessão", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) { e.Proto = 2; resign(e) })
		}, proto.RejectProtoMismatch},
		{"validade longa demais", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) { e.Exp = e.TS + time.Hour.Milliseconds(); resign(e) })
		}, proto.RejectTTLTooLong},
		{"expirado", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) {
				e.TS -= (5 * time.Minute).Milliseconds()
				e.Exp = e.TS + time.Minute.Milliseconds()
				resign(e)
			})
		}, proto.RejectExpired},
		{"emitido no futuro", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) {
				e.TS += (3 * time.Minute).Milliseconds()
				e.Exp = e.TS + time.Minute.Milliseconds()
				resign(e)
			})
		}, proto.RejectNotYetValid},
		{"sem nonce", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) { e.Nonce = ""; resign(e) })
		}, proto.RejectBadPayload},
		{"alvo fora da allowlist", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, proto.RunScan{CIDRs: []string{"172.16.0.0/24"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"alvo maior que a allowlist", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, proto.RunScan{CIDRs: []string{"192.168.0.0/16"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"alvo em denied_cidrs", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, proto.RunScan{CIDRs: []string{"10.10.99.0/28"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"alvos demais", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, proto.RunScan{CIDRs: []string{"10.10.0.0/21"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"payload malformado", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRunScan, json.RawMessage(`[1,2]`), cmdKey)
		}, proto.RejectBadPayload},
		{"sondagem fora da allowlist", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1", Targets: []string{"192.168.0.10", "172.16.0.5"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"sondagem em denied_cidrs", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1", Targets: []string{"10.10.99.7"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"sondagem IPv6", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1", Targets: []string{"fe80::1"}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"sondagem sem alvos", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"sondagem com porta inválida", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p1", Targets: []string{"192.168.0.10"}, TCPPorts: []int{0}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"roteador fora da allowlist", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRouterCheck, proto.RouterCheck{CheckID: "r1", GatewayIP: "172.16.0.1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"roteador em denied_cidrs", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRouterCheck, proto.RouterCheck{CheckID: "r1", GatewayIP: "10.10.99.1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"roteador sem check_id", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRouterCheck, proto.RouterCheck{GatewayIP: "192.168.0.1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"roteador IPv6", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRouterCheck, proto.RouterCheck{CheckID: "r1", GatewayIP: "fe80::1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"riscos fora da allowlist", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRiskCheck, proto.RiskCheck{CheckID: "k1", Tasks: []proto.RiskTask{{IP: "172.16.0.5", Check: proto.RiskCheckTelnet, Port: 23}}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"riscos com checagem fora da lista", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRiskCheck, proto.RiskCheck{CheckID: "k1", Tasks: []proto.RiskTask{{IP: "192.168.0.10", Check: "ssh_brute", Port: 22}}}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"riscos sem checagens", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeRiskCheck, proto.RiskCheck{CheckID: "k1"}, cmdKey)
		}, proto.RejectPolicyDenied},
		{"scan ativo com kill-switch local", func(t *testing.T) *proto.Envelope {
			return command(t, proto.TypeExecActiveCheck,
				proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22}, cmdKey)
		}, proto.RejectKillSwitch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := newGuard(t, false)
			cmd, err := g.Check(tc.env(t))
			if cmd != nil {
				t.Fatalf("comando recusado não pode devolver payload: %+v", cmd)
			}
			wantCode(t, err, tc.code)
		})
	}
}

func TestContractGuardAcceptsSignedCommand(t *testing.T) {
	g, _ := newGuard(t, false)
	cmd, err := g.Check(command(t, proto.TypeRunScan, proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/25", "10.10.1.0/24"}}, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	if rs, ok := cmd.(*proto.RunScan); !ok || rs.ScanID != "s1" {
		t.Fatalf("payload = %#v", cmd)
	}
}

// PROBE_PORTS é a coleta de base: passa com o kill-switch do Scan Ativo desligado.
func TestContractGuardAcceptsProbePorts(t *testing.T) {
	g, _ := newGuard(t, false)
	cmd, err := g.Check(command(t, proto.TypeProbePorts,
		proto.ProbePorts{ProbeID: "p1", Targets: []string{"192.168.0.10", "10.10.1.20"}, TCPPorts: []int{22}}, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	if pp, ok := cmd.(*proto.ProbePorts); !ok || pp.ProbeID != "p1" || len(pp.Targets) != 2 {
		t.Fatalf("payload = %#v", cmd)
	}
}

// ROUTER_CHECK só lê: passa com o kill-switch do Scan Ativo desligado.
func TestContractGuardAcceptsRouterCheck(t *testing.T) {
	g, _ := newGuard(t, false)
	cmd, err := g.Check(command(t, proto.TypeRouterCheck, proto.RouterCheck{CheckID: "r1", GatewayIP: "192.168.0.1", PublicIP: true}, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	if rc, ok := cmd.(*proto.RouterCheck); !ok || rc.GatewayIP != "192.168.0.1" || !rc.PublicIP {
		t.Fatalf("payload = %#v", cmd)
	}
}

// RISK_CHECK passa com o kill-switch do Scan Ativo desligado.
func TestContractGuardAcceptsRiskCheck(t *testing.T) {
	g, _ := newGuard(t, false)
	cmd, err := g.Check(command(t, proto.TypeRiskCheck, proto.RiskCheck{CheckID: "k1",
		Tasks: []proto.RiskTask{{IP: "192.168.0.10", Check: proto.RiskCheckSMB1, Port: 445}}}, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	if rk, ok := cmd.(*proto.RiskCheck); !ok || len(rk.Tasks) != 1 {
		t.Fatalf("payload = %#v", cmd)
	}
}

func TestCheckProbeMaxTargets(t *testing.T) {
	eff := localPolicy(t, false)
	eff.MaxTargetsPerCmd = 2
	err := eff.CheckProbe(proto.ProbePorts{ProbeID: "p", Targets: []string{"192.168.0.1", "192.168.0.2", "192.168.0.3"}})
	if err == nil {
		t.Fatal("3 alvos com max_targets_per_cmd=2 deveriam ser recusados")
	}
}

func TestContractGuardReplay(t *testing.T) {
	g, _ := newGuard(t, false)
	e := command(t, proto.TypePing, proto.Ping{}, cmdKey)
	if _, err := g.Check(e); err != nil {
		t.Fatal(err)
	}
	_, err := g.Check(e)
	wantCode(t, err, proto.RejectReplay)
}

func TestContractGuardRejectsBeforeSessionNegotiated(t *testing.T) {
	g, err := New(Options{Keys: trusted(), AgentID: agentID, Local: localPolicy(t, false), Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.Check(command(t, proto.TypePing, proto.Ping{}, cmdKey))
	wantCode(t, err, proto.RejectProtoMismatch)
}

// Um comando capturado antes de um reinício do agente não pode ser reaplicado,
// mesmo dentro do exp, porque o cache de nonces se perdeu.
func TestContractGuardRejectsCommandsFromBeforeStart(t *testing.T) {
	e := command(t, proto.TypePing, proto.Ping{}, cmdKey, func(e *proto.Envelope) {
		e.TS -= (2 * time.Minute).Milliseconds()
		e.Exp = e.TS + (4 * time.Minute).Milliseconds()
		resign(e)
	})
	g, _ := newGuard(t, false)
	_, err := g.Check(e)
	wantCode(t, err, proto.RejectExpired)
}

func TestGuardNoncesExpire(t *testing.T) {
	g, c := newGuard(t, false)
	for range 3 {
		if _, err := g.Check(command(t, proto.TypePing, proto.Ping{}, cmdKey)); err != nil {
			t.Fatal(err)
		}
	}
	c.t = t0.Add(10 * time.Minute)
	g.pruneNonces(c.t.UnixMilli())
	if len(g.nonces) != 0 {
		t.Fatalf("%d nonces não expiraram", len(g.nonces))
	}
}

// A política do servidor só restringe: não liga o kill-switch, não amplia
// sub-redes, portas nem limites.
func TestContractServerPolicyCannotWiden(t *testing.T) {
	g, _ := newGuard(t, false)
	pol := proto.Policy{
		ScanIntervalSeconds: 600,
		AllowedCIDRs:        []string{"0.0.0.0/0", "172.16.0.0/12", "192.168.0.128/25"},
		MaxTargetsPerCmd:    1_000_000,
		MaxConcurrentConns:  100,
		ActiveScanEnabled:   true,
	}
	if _, err := g.Check(command(t, proto.TypePolicy, pol, cmdKey)); err != nil {
		t.Fatal(err)
	}
	eff := g.Effective()
	if eff.ActiveScanEnabled {
		t.Error("servidor ligou o Scan Ativo com kill-switch local desligado")
	}
	if eff.MaxTargetsPerCmd != 1024 || eff.MaxConcurrentConns != 6 {
		t.Errorf("limites ampliados: %+v", eff)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("10.10.0.0/16"), netip.MustParsePrefix("192.168.0.128/25")}
	if len(eff.Allowed) != len(want) {
		t.Fatalf("allowed = %v, quer %v", eff.Allowed, want)
	}
	for _, w := range want {
		if !slices.Contains(eff.Allowed, w) {
			t.Fatalf("allowed = %v, quer %v", eff.Allowed, want)
		}
	}
	if err := eff.CheckTargets([]string{"172.16.0.0/24"}); err == nil {
		t.Error("servidor ampliou a allowlist para 172.16.0.0/12")
	}
}

func TestServerPolicyNarrows(t *testing.T) {
	g, _ := newGuard(t, true)
	pol := proto.Policy{AllowedCIDRs: []string{"192.168.0.0/25"}, MaxTargetsPerCmd: 64, AllowedPorts: []int{22, 80}, ActiveScanEnabled: true}
	if _, err := g.Check(command(t, proto.TypePolicy, pol, cmdKey)); err != nil {
		t.Fatal(err)
	}
	eff := g.Effective()
	if err := eff.CheckTargets([]string{"192.168.0.128/26"}); err == nil {
		t.Error("fora da allowlist do servidor deveria falhar")
	}
	if err := eff.CheckTargets([]string{"192.168.0.0/25"}); err == nil {
		t.Error("128 alvos > 64 deveria falhar")
	}
	if err := eff.CheckTargets([]string{"192.168.0.0/26"}); err != nil {
		t.Error(err)
	}
	ok := proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22, TimeoutMS: 1000}
	if err := eff.CheckActive(ok); err != nil {
		t.Errorf("check permitido recusado: %v", err)
	}
	for _, bad := range []proto.ActiveCheck{
		{Check: "exploit", Target: "192.168.0.10", Port: 22},
		{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 443},
		{Check: proto.CheckBannerGrab, Target: "8.8.8.8", Port: 22},
		{Check: proto.CheckBannerGrab, Target: "não-ip", Port: 22},
		{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22, TimeoutMS: 60_000},
		{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: 22, Path: "/etc/passwd"},
		{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: 22, Path: ""},
		{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 22, Path: "/"},
		{Check: proto.CheckTCPConnect, Target: "192.168.0.10", Port: 22, HTTPS: true},
	} {
		if err := eff.CheckActive(bad); err == nil {
			t.Errorf("check %+v deveria ser recusado", bad)
		}
	}
	if err := eff.CheckActive(proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: 22, Path: "/robots.txt", HTTPS: true}); err != nil {
		t.Errorf("http_get da lista recusado: %v", err)
	}
	// A 9100 fica bloqueada para http_get mesmo sem allowed_ports.
	open := eff
	open.AllowedPorts = nil
	if err := open.CheckActive(proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: 9100, Path: "/"}); err == nil {
		t.Error("http_get na 9100 deveria ser recusado")
	}
	if err := open.CheckActive(proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "192.168.0.10", Port: 9100}); err != nil {
		t.Errorf("banner na 9100 recusado: %v", err)
	}
}

// RUN_SCAN sem CIDRs ("Varrer agora" antes de o servidor conhecer as
// sub-redes): o agente escolhe as sub-redes das interfaces que a política
// permite inteiras, com /16 cortada na /24 do host.
func TestRunScanWithoutTargetsUsesHostSubnets(t *testing.T) {
	c := &clock{t: t0}
	host := func() ([]netip.Prefix, error) {
		return []netip.Prefix{
			netip.MustParsePrefix("192.168.0.10/24"), // permitida
			netip.MustParsePrefix("10.10.5.7/16"),    // /16 > /22: vira 10.10.5.0/24, permitida
			netip.MustParsePrefix("172.16.0.2/24"),   // fora de allowed_cidrs
			netip.MustParsePrefix("fd00::1/64"),      // IPv6: ignorada
		}, nil
	}
	g, err := New(Options{Keys: trusted(), AgentID: agentID, Local: localPolicy(t, false), Now: c.now, HostAddrs: host})
	if err != nil {
		t.Fatal(err)
	}
	g.SetProto(1)
	got, err := g.Check(command(t, proto.TypeRunScan, proto.RunScan{ScanID: "s1"}, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.0.0/24", "10.10.5.0/24"}
	if r := got.(*proto.RunScan); !slices.Equal(r.CIDRs, want) {
		t.Fatalf("CIDRs = %v, quer %v", r.CIDRs, want)
	}

	// Nenhuma interface permitida: recusa por política.
	g2, _ := New(Options{Keys: trusted(), AgentID: agentID, Local: localPolicy(t, false), Now: c.now,
		HostAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("172.16.0.2/24")}, nil }})
	g2.SetProto(1)
	_, err = g2.Check(command(t, proto.TypeRunScan, proto.RunScan{ScanID: "s2"}, cmdKey))
	wantCode(t, err, proto.RejectPolicyDenied)

	// A sub-rede negada (10.10.99.0/24) não entra.
	eff := localPolicy(t, false)
	if got := eff.DefaultTargets([]netip.Prefix{netip.MustParsePrefix("10.10.99.5/24")}); len(got) != 0 {
		t.Fatalf("DefaultTargets incluiu sub-rede negada: %v", got)
	}
}

func TestCheckProbeMode(t *testing.T) {
	eff := localPolicy(t, false)
	for _, m := range []string{"", proto.ProbeModeQuick, proto.ProbeModeStandard, proto.ProbeModeDeep} {
		if err := eff.CheckProbe(proto.ProbePorts{ProbeID: "p", Targets: []string{"192.168.0.1"}, Mode: m}); err != nil {
			t.Errorf("modo %q recusado: %v", m, err)
		}
	}
	if err := eff.CheckProbe(proto.ProbePorts{ProbeID: "p", Targets: []string{"192.168.0.1"}, Mode: "total"}); err == nil {
		t.Error("modo desconhecido deveria ser recusado")
	}
}
