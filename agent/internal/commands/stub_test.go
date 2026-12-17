package commands

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func TestStub(t *testing.T) {
	s := Stub{Now: func() time.Time { return time.UnixMilli(1000) }}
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
