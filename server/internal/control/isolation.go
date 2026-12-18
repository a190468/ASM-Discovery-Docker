package control

import (
	"context"

	"github.com/a190468/asm-discovery-docker/proto"
)

// IsolationRequest é um ISOLATION_TEST enviado a um agente.
type IsolationRequest struct {
	AgentID    string `json:"agent_id"`
	TestID     string `json:"test_id"`
	DetectOnly bool   `json:"detect_only"`
	Targets    int    `json:"targets"`
}

// RunIsolation manda o ISOLATION_TEST ao 1º agente conectado da rede. Com
// detectOnly, só pergunta onde está a interface de visitantes (passo
// "Conectar"); senão, testa os aparelhos da rede principal.
func (c *Control) RunIsolation(ctx context.Context, networkID, guestName string, detectOnly bool) (*IsolationRequest, error) {
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	connected := map[string]bool{}
	for _, a := range h.List() {
		if a.Connected {
			connected[a.ID] = true
		}
	}
	list, err := c.engine.NetworkAgents(ctx, networkID)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if !connected[a.ID] {
			continue
		}
		req := &IsolationRequest{AgentID: a.ID, TestID: proto.NewID("iso"), DetectOnly: detectOnly}
		cmd := proto.IsolationTest{TestID: req.TestID, DetectOnly: detectOnly}
		if !detectOnly {
			if cmd.Targets, err = c.engine.PrepareIsolation(ctx, networkID, a.ID, req.TestID, guestName); err != nil {
				return nil, err
			}
			req.Targets = len(cmd.Targets)
		}
		if _, err := h.Send(ctx, a.ID, proto.TypeIsolationTest, cmd); err != nil {
			c.log.Warn("ISOLATION_TEST não enviado", "agent_id", a.ID, "err", err)
			continue
		}
		c.broker.Publish(Event{Type: EventIsolationStarted, NetworkID: networkID, AgentID: a.ID, CheckID: req.TestID})
		return req, nil
	}
	return nil, ErrNoAgent
}
