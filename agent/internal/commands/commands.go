// Package commands executa os comandos já aprovados pelo guard.
//
// PING responde pong. RUN_SCAN chama o Scanner (Discovery Collector) e devolve
// um SCAN_RESULT. EXEC_ACTIVE_CHECK ainda é stub ("stub": true, sem tocar a
// rede) até o PR de sondagem de portas.
package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Scanner executa uma varredura de descoberta (discovery.Collector).
type Scanner interface {
	Scan(ctx context.Context, scanID string, cidrs []string) (*proto.ScanResult, error)
}

// Runner implementa transport.Executor.
type Runner struct {
	Now func() time.Time
	// Scanner nil = RUN_SCAN devolve um resultado stub (usado em testes de transporte).
	Scanner Scanner
}

// Execute devolve o RESULT do comando, ou nil para POLICY.
func (s Runner) Execute(ctx context.Context, cmdID string, cmd any) (*proto.Result, error) {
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
		kind = proto.KindScan
		if s.Scanner == nil {
			data = map[string]any{"scan_id": c.ScanID, "cidrs": c.CIDRs, "stub": true, "devices": []any{}}
			break
		}
		started := now().UnixMilli()
		res, err := s.Scanner.Scan(ctx, c.ScanID, c.CIDRs)
		if err != nil {
			// Falha total ainda gera SCAN_RESULT: o servidor precisa saber que a
			// varredura rodou e falhou, e não contar como "aparelhos ausentes".
			res = &proto.ScanResult{ScanID: c.ScanID, StartedAt: started, FinishedAt: now().UnixMilli(),
				CIDRs: c.CIDRs, Scopes: []proto.ScanScope{}, Warnings: []string{"varredura falhou: " + err.Error()}}
		}
		data = res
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
