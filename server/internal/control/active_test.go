package control

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
)

// O resultado do agente (RESULT kind=active_check com o cmd_id) encerra a
// espera; a recusa (CMD_ACK rejected) vira ErrActiveRejected; um resultado que
// chega antes da espera não se perde.
func TestActiveExec(t *testing.T) {
	ctx := context.Background()
	c, e, _ := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}, ch: make(chan sent, 4)}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	chk := proto.ActiveCheck{Check: proto.CheckTCPConnect, Target: "192.168.9.5", Port: 22}

	// fakeHub devolve sempre cmd_1.
	go func() {
		<-hub.ch
		data, _ := json.Marshal(proto.ActiveCheckResult{Check: proto.CheckTCPConnect, Port: 22, State: proto.ActiveOpen})
		if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_a1", CmdID: "cmd_1", Kind: proto.KindActiveCheck,
			ObservedAt: time.Now().UnixMilli(), Data: data}); err != nil {
			t.Error(err)
		}
	}()
	res, err := c.ActiveExec(ctx, devseed.AgentID, chk)
	if err != nil || res.State != proto.ActiveOpen {
		t.Fatalf("resultado = %+v %v", res, err)
	}

	// Recusa que chega antes da espera (fica guardada em early).
	c.CommandAck(ctx, devseed.AgentID, proto.CmdAck{CmdID: "cmd_1", Status: proto.CmdRejected, Code: proto.RejectKillSwitch, Reason: "desligado"})
	go func() { <-hub.ch }()
	_, err = c.ActiveExec(ctx, devseed.AgentID, chk)
	var rej *ErrActiveRejected
	if !errors.As(err, &rej) || rej.Code != proto.RejectKillSwitch {
		t.Fatalf("recusa = %v", err)
	}

	// Sem hub: sem agente.
	c2, _, _ := setup(t)
	if _, err := c2.ActiveExec(ctx, devseed.AgentID, chk); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem hub: %v", err)
	}
}

// ActiveAgentFor acha o agente que já varreu a sub-rede do IP.
func TestActiveAgentFor(t *testing.T) {
	ctx := context.Background()
	c, e, _ := setup(t)
	c.SetHub(&fakeHub{connected: []string{devseed.AgentID}})
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ActiveAgentFor(ctx, "net_default", "192.168.9.5"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem varredura: %v", err)
	}
	sr := proto.ScanResult{Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24", AgentIP: "192.168.9.2",
		GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
		Devices: []proto.ScanDevice{{IP: "192.168.9.1", MAC: "00:11:22:33:44:55", IsGateway: true, Sources: []string{proto.SourceARPSweep}}}}}}
	data, _ := json.Marshal(sr)
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan,
		ObservedAt: time.Now().Add(-time.Hour).UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	ag, err := c.ActiveAgentFor(ctx, "net_default", "192.168.9.5")
	if err != nil || ag.AgentID != devseed.AgentID || !ag.Connected || ag.Enabled {
		t.Fatalf("agente = %+v %v", ag, err)
	}
	if _, err := c.ActiveAgentFor(ctx, "net_default", "10.0.0.5"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("outra sub-rede: %v", err)
	}
}
