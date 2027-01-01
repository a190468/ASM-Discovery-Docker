package guard

import (
	"slices"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
)

type fakeGate struct{ deny string }

func (f *fakeGate) Filter(in []string) []string {
	return slices.DeleteFunc(slices.Clone(in), func(s string) bool { return f.deny == "*" || strings.HasPrefix(s, f.deny) })
}

// Sem autorização, todo comando que toca aparelhos é recusado; com parte da
// rede autorizada, só essa parte segue.
func TestContractGuardRequiresScanAuthorization(t *testing.T) {
	g, _ := newGuard(t, true)
	gate := &fakeGate{deny: "*"}
	g.gate = gate
	cmds := []struct {
		typ     string
		payload any
	}{
		{proto.TypeRunScan, proto.RunScan{ScanID: "s", CIDRs: []string{"192.168.0.0/24"}}},
		{proto.TypeProbePorts, proto.ProbePorts{ProbeID: "p", Targets: []string{"192.168.0.5", "192.168.0.6"}}},
		{proto.TypeExecActiveCheck, proto.ActiveCheck{Check: proto.CheckTCPConnect, Target: "192.168.0.5", Port: 80}},
		{proto.TypeRouterCheck, proto.RouterCheck{CheckID: "r", GatewayIP: "192.168.0.1"}},
		{proto.TypeRiskCheck, proto.RiskCheck{CheckID: "k", Tasks: []proto.RiskTask{{IP: "192.168.0.5", Check: proto.RiskCheckTelnet, Port: 23}}}},
		{proto.TypeIsolationTest, proto.IsolationTest{TestID: "i", Targets: []proto.IsolationTarget{{IP: "192.168.0.5"}}}},
	}
	for _, c := range cmds {
		_, err := g.Check(command(t, c.typ, c.payload, cmdKey))
		wantCode(t, err, proto.RejectNotAuthorized)
	}
	if _, err := g.Check(command(t, proto.TypePing, proto.Ping{}, cmdKey)); err != nil {
		t.Fatalf("PING não depende de autorização: %v", err)
	}
	gate.deny = "192.168.0.6"
	cmd, err := g.Check(command(t, cmds[1].typ, cmds[1].payload, cmdKey))
	if err != nil {
		t.Fatal(err)
	}
	if got := cmd.(*proto.ProbePorts).Targets; !slices.Equal(got, []string{"192.168.0.5"}) {
		t.Fatalf("alvos = %v", got)
	}
	// A POLICY chega a quem guarda a lista antes do próximo comando.
	var seen *proto.Policy
	g.onPolicy = func(p *proto.Policy) { seen = p }
	if _, err := g.Check(command(t, proto.TypePolicy, proto.Policy{ScanAuth: &proto.ScanAuth{Networks: []string{"aa"}}}, cmdKey)); err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.ScanAuth == nil || len(seen.ScanAuth.Networks) != 1 {
		t.Fatalf("política = %+v", seen)
	}
}
