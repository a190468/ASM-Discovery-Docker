// Package commands executa os comandos já aprovados pelo guard.
//
// Neste PR (protocolo e transporte) as execuções são stubs: PING responde pong,
// RUN_SCAN e EXEC_ACTIVE_CHECK devolvem resultados marcados com "stub": true,
// sem tocar a rede. Descoberta e sondagem de portas entram nos PRs seguintes do
// Marco 1 e substituem estes stubs.
package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Stub implementa transport.Executor sem coleta real.
type Stub struct {
	Now func() time.Time
}

// Execute devolve o RESULT do comando, ou nil para POLICY.
func (s Stub) Execute(_ context.Context, cmdID string, cmd any) (*proto.Result, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var kind string
	var data any
	switch c := cmd.(type) {
	case *proto.Policy:
		return nil, nil
	case *proto.Ping:
		kind, data = proto.KindPong, map[string]any{"agent_time": now().UnixMilli()}
	case *proto.RunScan:
		kind, data = proto.KindScan, map[string]any{"scan_id": c.ScanID, "cidrs": c.CIDRs, "stub": true, "devices": []any{}}
	case *proto.ActiveCheck:
		kind, data = proto.KindActiveCheck, map[string]any{"check": c.Check, "target": c.Target, "port": c.Port,
			"stub": true, "status": "not_implemented"}
	default:
		return nil, fmt.Errorf("comando sem executor: %T", cmd)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return &proto.Result{
		ResultID:   proto.NewID("res"),
		CmdID:      cmdID,
		Kind:       kind,
		ObservedAt: now().UnixMilli(),
		Data:       raw,
	}, nil
}
