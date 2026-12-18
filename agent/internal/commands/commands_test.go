package commands

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/guard"
	"github.com/a190468/asm-discovery-docker/agent/internal/prober"
	"github.com/a190468/asm-discovery-docker/agent/internal/router"
	"github.com/a190468/asm-discovery-docker/proto"
)

func TestRunnerSemScanner(t *testing.T) {
	s := &Runner{Now: func() time.Time { return time.UnixMilli(1000) }}
	if r, err := s.Execute(context.Background(), "cmd_p", &proto.Policy{}); r != nil || err != nil {
		t.Fatalf("POLICY não gera RESULT: %v %v", r, err)
	}
	for cmd, kind := range map[any]string{
		&proto.Ping{}:        proto.KindPong,
		&proto.RunScan{}:     proto.KindScan,
		&proto.ActiveCheck{}: proto.KindActiveCheck,
	} {
		r, err := s.Execute(context.Background(), "cmd_1", cmd)
		if err != nil || r.Kind != kind || r.CmdID != "cmd_1" || r.ObservedAt != 1000 || r.ResultID == "" {
			t.Fatalf("%T: r=%+v err=%v", cmd, r, err)
		}
		if kind != proto.KindPong {
			var d map[string]any
			_ = json.Unmarshal(r.Data, &d)
			if d["stub"] != true {
				t.Fatalf("%T: resultado sem marca stub: %s", cmd, r.Data)
			}
		}
	}
	if _, err := s.Execute(context.Background(), "x", "desconhecido"); err == nil {
		t.Fatal("tipo sem executor deveria falhar")
	}
}

type fakeScanner struct {
	res *proto.ScanResult
	err error
	got []string
}

func (f *fakeScanner) Scan(_ context.Context, scanID string, cidrs []string) (*proto.ScanResult, error) {
	f.got = append([]string{scanID}, cidrs...)
	return f.res, f.err
}

func TestRunnerRunScan(t *testing.T) {
	fs := &fakeScanner{res: &proto.ScanResult{ScanID: "s1", Scopes: []proto.ScanScope{{Interface: "eth0",
		Devices: []proto.ScanDevice{{IP: "192.168.0.10", Sources: []string{proto.SourceARPSweep}}}}}}}
	r, err := (&Runner{Scanner: fs}).Execute(context.Background(), "cmd_1",
		&proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/24"}})
	if err != nil || r.Kind != proto.KindScan {
		t.Fatalf("r=%+v err=%v", r, err)
	}
	if fs.got[0] != "s1" || fs.got[1] != "192.168.0.0/24" {
		t.Fatalf("scanner recebeu %v", fs.got)
	}
	var sr proto.ScanResult
	if err := json.Unmarshal(r.Data, &sr); err != nil || len(sr.Scopes) != 1 || sr.Scopes[0].Devices[0].IP != "192.168.0.10" {
		t.Fatalf("data=%s err=%v", r.Data, err)
	}
}

func TestRunnerRunScanFalhaViraAviso(t *testing.T) {
	fs := &fakeScanner{err: errors.New("listar interfaces: boom")}
	r, err := (&Runner{Scanner: fs}).Execute(context.Background(), "cmd_1",
		&proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	var sr proto.ScanResult
	if err := json.Unmarshal(r.Data, &sr); err != nil || sr.ScanID != "s1" || len(sr.Warnings) != 1 || sr.Scopes == nil {
		t.Fatalf("data=%s err=%v", r.Data, err)
	}
}

type fakeProber struct {
	req prober.Request
	res *proto.ProbeResult
	err error
}

func (f *fakeProber) Probe(_ context.Context, req prober.Request) (*proto.ProbeResult, error) {
	f.req = req
	if req.Progress != nil {
		req.Progress(proto.ProbeProgress{ProbeID: req.ProbeID, Done: 1, Total: 1})
	}
	return f.res, f.err
}

// PROBE_PORTS leva os limites da política efetiva ao prober e devolve kind=probe.
func TestRunnerProbePorts(t *testing.T) {
	fp := &fakeProber{res: &proto.ProbeResult{ProbeID: "p1", Catalog: "c", TCPPorts: []int{22}, UDPPorts: []int{},
		Targets: []proto.ProbeTarget{{IP: "192.168.0.10", TCPOpen: []int{22}}}}}
	var progress []proto.ProbeProgress
	r := &Runner{
		Prober: fp,
		Policy: func() guard.Effective {
			return guard.Effective{MaxConcurrentConns: 3, AllowedPorts: map[int]bool{22: true}}
		},
		Progress: func(p proto.ProbeProgress) { progress = append(progress, p) },
	}
	res, err := r.Execute(context.Background(), "cmd_7", &proto.ProbePorts{ProbeID: "p1", Targets: []string{"192.168.0.10"}, TCPPorts: []int{22}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != proto.KindProbe || res.CmdID != "cmd_7" {
		t.Fatalf("RESULT: %+v", res)
	}
	if fp.req.PerDevice != 3 || !fp.req.AllowedPorts[22] || fp.req.CmdID != "cmd_7" || fp.req.Targets[0].String() != "192.168.0.10" {
		t.Fatalf("request ao prober: %+v", fp.req)
	}
	if len(progress) != 1 {
		t.Fatalf("andamento não repassado: %+v", progress)
	}
	var pr proto.ProbeResult
	if err := json.Unmarshal(res.Data, &pr); err != nil || pr.ProbeID != "p1" || pr.Targets[0].TCPOpen[0] != 22 {
		t.Fatalf("data: %s (%v)", res.Data, err)
	}

	// Falha total ainda gera PROBE_RESULT com o motivo.
	fp.res, fp.err = nil, errors.New("sem rede")
	res, err = r.Execute(context.Background(), "cmd_8", &proto.ProbePorts{ProbeID: "p2", Targets: []string{"192.168.0.10"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(res.Data, &pr)
	if pr.ProbeID != "p2" || len(pr.Warnings) != 1 {
		t.Fatalf("falha total: %s", res.Data)
	}

	// Sem prober: stub.
	res, err = (&Runner{}).Execute(context.Background(), "cmd_9", &proto.ProbePorts{ProbeID: "p3", Targets: []string{"192.168.0.10"}})
	if err != nil || res.Kind != proto.KindProbe {
		t.Fatalf("stub: %+v %v", res, err)
	}
}

type fakeRouter struct{ req router.Request }

func (f *fakeRouter) Check(_ context.Context, req router.Request) *proto.RouterResult {
	f.req = req
	return &proto.RouterResult{CheckID: req.CheckID, GatewayIP: req.Gateway.String(), UPnP: proto.UPnPNo, Maps: []proto.UPnPMapping{}}
}

// ROUTER_CHECK leva internet_lookup_enabled e allowed_ports ao checker.
func TestRunnerRouterCheck(t *testing.T) {
	fr := &fakeRouter{}
	r := &Runner{Router: fr, Policy: func() guard.Effective {
		return guard.Effective{InternetLookupEnabled: true, AllowedPorts: map[int]bool{1900: true}}
	}}
	res, err := r.Execute(context.Background(), "cmd_r", &proto.RouterCheck{CheckID: "r1", GatewayIP: "192.168.0.1", PublicIP: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != proto.KindRouter || res.CmdID != "cmd_r" {
		t.Fatalf("RESULT: %+v", res)
	}
	if !fr.req.PublicIP || !fr.req.InternetAllowed || fr.req.Gateway.String() != "192.168.0.1" ||
		!fr.req.PortAllowed(1900) || fr.req.PortAllowed(80) {
		t.Fatalf("request: %+v", fr.req)
	}
	var rr proto.RouterResult
	if err := json.Unmarshal(res.Data, &rr); err != nil || rr.CheckID != "r1" || rr.UPnP != proto.UPnPNo {
		t.Fatalf("data: %s (%v)", res.Data, err)
	}
	// Sem checker: stub.
	res, err = (&Runner{}).Execute(context.Background(), "cmd_s", &proto.RouterCheck{CheckID: "r2", GatewayIP: "192.168.0.1"})
	if err != nil || res.Kind != proto.KindRouter {
		t.Fatalf("stub: %+v %v", res, err)
	}
}
