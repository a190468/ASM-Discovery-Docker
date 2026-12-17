package commands

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func TestRunnerSemScanner(t *testing.T) {
	s := Runner{Now: func() time.Time { return time.UnixMilli(1000) }}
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
	r, err := Runner{Scanner: fs}.Execute(context.Background(), "cmd_1",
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
	r, err := Runner{Scanner: fs}.Execute(context.Background(), "cmd_1",
		&proto.RunScan{ScanID: "s1", CIDRs: []string{"192.168.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	var sr proto.ScanResult
	if err := json.Unmarshal(r.Data, &sr); err != nil || sr.ScanID != "s1" || len(sr.Warnings) != 1 || sr.Scopes == nil {
		t.Fatalf("data=%s err=%v", r.Data, err)
	}
}
