package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Scan ativo (Marco 5, PR 4): o servidor manda cada verificação escolhida
// pelo Claude ao agente que cobre o aparelho (EXEC_ACTIVE_CHECK) e espera o
// RESULT kind=active_check, ou a recusa do agente (CMD_ACK rejected: kill-
// switch, política local), ou o prazo.

// EventActiveScan avisa a tela que o Scan ativo de um aparelho (DeviceID)
// mudou; a tela relê o estado.
const EventActiveScan = "active_scan"

// activeWait: além do prazo da verificação no agente (no máximo 10 s), o
// tempo para o comando ir e o resultado voltar.
const activeWait = 25 * time.Second

// earlyTTL: resultado que chegou antes de o servidor registrar a espera.
const earlyTTL = time.Minute

// ErrActiveRejected é a recusa do agente (política local).
type ErrActiveRejected struct{ Code, Reason string }

func (e *ErrActiveRejected) Error() string {
	return fmt.Sprintf("o agente recusou (%s): %s", e.Code, e.Reason)
}

// ErrActiveTimeout: o agente não respondeu no prazo.
var ErrActiveTimeout = errors.New("o agente não respondeu a tempo")

type activeReply struct {
	res *proto.ActiveCheckResult
	ack *proto.CmdAck
	at  time.Time
}

type activeWaits struct {
	mu    sync.Mutex
	wait  map[string]chan activeReply // cmd_id → espera
	early map[string]activeReply      // chegou antes da espera
}

func (w *activeWaits) deliver(cmdID string, r activeReply, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ch, ok := w.wait[cmdID]; ok {
		delete(w.wait, cmdID)
		ch <- r
		return
	}
	if w.early == nil {
		w.early = map[string]activeReply{}
	}
	for id, e := range w.early {
		if now.Sub(e.at) > earlyTTL {
			delete(w.early, id)
		}
	}
	r.at = now
	w.early[cmdID] = r
}

func (w *activeWaits) register(cmdID string) chan activeReply {
	ch := make(chan activeReply, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	if r, ok := w.early[cmdID]; ok {
		delete(w.early, cmdID)
		ch <- r
		return ch
	}
	if w.wait == nil {
		w.wait = map[string]chan activeReply{}
	}
	w.wait[cmdID] = ch
	return ch
}

func (w *activeWaits) drop(cmdID string) {
	w.mu.Lock()
	delete(w.wait, cmdID)
	w.mu.Unlock()
}

// ActiveAgent é o agente que cobre um aparelho e o estado do kill-switch
// local dele (o que o agente anunciou ao conectar).
type ActiveAgent struct {
	AgentID   string `json:"agent_id"`
	Hostname  string `json:"hostname,omitempty"`
	Connected bool   `json:"connected"`
	Enabled   bool   `json:"active_scan_enabled"`
	// LastRejection: a última recusa de comando do agente (código: motivo).
	LastRejection string `json:"last_rejection,omitempty"`
}

// ActiveAgentFor acha o agente da rede que cobre o IP (uma sub-rede que ele
// já varreu), preferindo um conectado. Sem nenhum, devolve ErrNoAgent.
func (c *Control) ActiveAgentFor(ctx context.Context, networkID, ip string) (ActiveAgent, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ActiveAgent{}, ErrNoAgent
	}
	live := map[string]ActiveAgent{}
	if h := c.sender(); h != nil {
		for _, a := range h.List() {
			live[a.ID] = ActiveAgent{AgentID: a.ID, Connected: a.Connected, Enabled: a.ActiveScanEnabled, LastRejection: a.LastRejection}
		}
	}
	list, err := c.engine.NetworkAgents(ctx, networkID)
	if err != nil {
		return ActiveAgent{}, err
	}
	var found *ActiveAgent
	for _, a := range list {
		cidrs, err := c.engine.AgentScanCIDRs(ctx, a.ID)
		if err != nil {
			return ActiveAgent{}, err
		}
		covers := false
		for _, s := range cidrs {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(addr) {
				covers = true
			}
		}
		if !covers {
			continue
		}
		v := live[a.ID]
		v.AgentID, v.Hostname = a.ID, a.Hostname
		if v.Connected {
			return v, nil
		}
		if found == nil {
			found = &v
		}
	}
	if found == nil {
		return ActiveAgent{}, ErrNoAgent
	}
	return *found, nil
}

// ActiveExec manda uma verificação ao agente e espera a resposta.
func (c *Control) ActiveExec(ctx context.Context, agentID string, chk proto.ActiveCheck) (*proto.ActiveCheckResult, error) {
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	cmdID, err := h.Send(ctx, agentID, proto.TypeExecActiveCheck, chk)
	if err != nil {
		return nil, err
	}
	ch := c.active.register(cmdID)
	defer c.active.drop(cmdID)
	t := time.NewTimer(activeWait)
	defer t.Stop()
	select {
	case r := <-ch:
		if r.ack != nil {
			return nil, &ErrActiveRejected{Code: r.ack.Code, Reason: r.ack.Reason}
		}
		return r.res, nil
	case <-t.C:
		return nil, ErrActiveTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// CommandAck implementa agents.AckSink: a recusa de um EXEC_ACTIVE_CHECK
// encerra a espera.
func (c *Control) CommandAck(_ context.Context, _ string, a proto.CmdAck) {
	if a.Status != proto.CmdRejected || a.CmdID == "" {
		return
	}
	// Mesmo sem espera registrada (a recusa pode chegar antes): fica em early
	// por earlyTTL; recusas de outros comandos só expiram ali.
	ack := a
	c.active.deliver(a.CmdID, activeReply{ack: &ack}, c.now())
}

func (c *Control) activeResult(r *proto.Result) {
	if r.CmdID == "" {
		return
	}
	var res proto.ActiveCheckResult
	if err := json.Unmarshal(r.Data, &res); err != nil {
		c.log.Warn("ACTIVE_CHECK_RESULT ilegível", "cmd_id", r.CmdID, "err", err)
		return
	}
	c.active.deliver(r.CmdID, activeReply{res: &res}, c.now())
}

// PublishActive avisa a tela que o Scan ativo do aparelho mudou.
func (c *Control) PublishActive(networkID, deviceID string) {
	c.broker.Publish(Event{Type: EventActiveScan, NetworkID: networkID, DeviceID: deviceID})
}

// RejectCode implementa ai.ActiveRejected.
func (e *ErrActiveRejected) RejectCode() (string, string) { return e.Code, e.Reason }
