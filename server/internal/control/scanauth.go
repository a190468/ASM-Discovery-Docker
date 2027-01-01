package control

import (
	"context"
	"errors"
	"slices"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// ErrNotAuthorized: há agente conectado, mas ninguém autorizou a varredura da
// rede em que ele está.
var ErrNotAuthorized = errors.New("a varredura desta rede ainda não foi autorizada")

func (c *Control) agentInfo(agentID string) (agents.AgentInfo, bool) {
	h := c.sender()
	if h == nil {
		return agents.AgentInfo{}, false
	}
	list := h.List()
	i := slices.IndexFunc(list, func(a agents.AgentInfo) bool { return a.ID == agentID })
	if i < 0 {
		return agents.AgentInfo{}, false
	}
	return list[i], true
}

// canScan diz se o agente está em alguma rede liberada. Sem saber onde ele está
// (agente antigo), basta o local ter uma rede liberada: a conferência de cada
// rede é feita quando o resultado chega.
func (c *Control) canScan(ctx context.Context, agentID string) (bool, error) {
	if !c.engine.RequireScanAuth() {
		return true, nil
	}
	netID, err := c.engine.AgentNetwork(ctx, agentID)
	if err != nil {
		return false, err
	}
	keys, err := c.engine.AllowedScanKeys(ctx, netID)
	if err != nil {
		return false, err
	}
	info, _ := c.agentInfo(agentID)
	if len(info.Networks) == 0 {
		return len(keys) > 0, nil
	}
	return slices.ContainsFunc(info.Networks, func(n proto.LocalNetwork) bool { return slices.Contains(keys, n.Key) }), nil
}

// WaitingAuth diz se o agente está parado esperando a autorização da rede.
func (c *Control) WaitingAuth(ctx context.Context, agentID string) (bool, error) {
	ok, err := c.canScan(ctx, agentID)
	return !ok, err
}

// oldAgentWaiting: agente sem a trava, num local em que há rede pendente ou
// negada e nenhuma liberada.
func (c *Control) oldAgentWaiting(ctx context.Context, agentID, netID string, allowed []string) (bool, error) {
	if info, ok := c.agentInfo(agentID); !ok || info.ScanAuth || len(allowed) > 0 {
		return false, nil
	}
	list, err := c.engine.ScanAuthorizations(ctx, netID)
	return len(list) > 0, err
}

// afterOldAgentScan: a varredura de um agente antigo pode ter trazido uma rede
// sem autorização (descartada na gravação). Reenvia a política, que desliga a
// varredura automática dele.
func (c *Control) afterOldAgentScan(ctx context.Context, agentID string) {
	if !c.engine.RequireScanAuth() {
		return
	}
	if info, ok := c.agentInfo(agentID); !ok || info.ScanAuth {
		return
	}
	if ok, err := c.canScan(ctx, agentID); err != nil || ok {
		return
	}
	c.sendPolicy(ctx, c.sender(), agentID)
}

// AgentNetworksSeen implementa agents.NetworkSink: rede nova fica pendente até
// alguém responder na interface.
func (c *Control) AgentNetworksSeen(ctx context.Context, agentID string, nets []proto.LocalNetwork) error {
	if !c.engine.RequireScanAuth() {
		return nil
	}
	created, err := c.engine.NetworksSeen(ctx, agentID, nets)
	if err != nil {
		return err
	}
	if created {
		c.log.Info("rede nova aguardando autorização para varrer", "agent_id", agentID)
	}
	return nil
}

// DecideScan grava a resposta, manda a lista nova aos agentes do local e, com a
// repetição desligada, pede a primeira varredura (com ela ligada, o agente
// começa sozinho ao receber a lista).
func (c *Control) DecideScan(ctx context.Context, networkID string, d inventory.ScanDecision) (string, error) {
	placed, err := c.engine.DecideScan(ctx, networkID, d)
	if err != nil {
		return "", err
	}
	if err := c.resendPolicy(ctx, networkID); err != nil {
		return "", err
	}
	if !d.Allow {
		return "", nil
	}
	on, err := c.engine.AutoScan(ctx, networkID)
	if err != nil || on {
		return placed, err
	}
	if _, err := c.RunScan(ctx, networkID); err != nil && !errors.Is(err, ErrNoAgent) && !errors.Is(err, ErrNotAuthorized) {
		return "", err
	}
	return placed, nil
}
