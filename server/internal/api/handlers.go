package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

func itoa(n int) string { return strconv.Itoa(n) }

// listAgents: estado dos agentes conectados, só das redes do usuário.
func (a *app) listAgents(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	list := []agents.AgentInfo{}
	if a.o.Agents != nil {
		for _, ag := range a.o.Agents.List() {
			nets, err := a.o.Inventory.AgentNetworks(r.Context(), ag.ID)
			if errors.Is(err, inventory.ErrNotFound) {
				continue
			}
			if err != nil {
				a.internal(w, "rede do agente", err)
				return
			}
			if slices.ContainsFunc(nets, func(n string) bool { return p.Can(n, authz.ActionViewNetwork) }) {
				list = append(list, ag)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": list})
}

func (a *app) devices(w http.ResponseWriter, r *http.Request) {
	list, err := a.o.Inventory.Devices(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "listar aparelhos", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": list})
}

func (a *app) summary(w http.ResponseWriter, r *http.Request) {
	s, err := a.o.Inventory.Summary(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "resumo", err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *app) sessionLog(w http.ResponseWriter, r *http.Request) {
	s, err := a.o.Inventory.SessionLog(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "log da sessão", err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

// AgentView é um agente da rede: o que o banco sabe mais o estado ao vivo.
type AgentView struct {
	inventory.AgentStatus
	Connected bool `json:"connected"`
	Buffered  int  `json:"buffered"`
	// Atividade e próxima varredura automática (cartão de Monitoramento).
	Activity            string     `json:"activity,omitempty"`
	NextScanAt          *time.Time `json:"next_scan_at,omitempty"`
	ScanIntervalSeconds int        `json:"scan_interval_seconds,omitempty"`
	// AutoScanPaused: o agente confirmou a pausa da varredura automática.
	AutoScanPaused bool `json:"auto_scan_paused,omitempty"`
	// WaitingAuth: parado até alguém autorizar a varredura da rede.
	WaitingAuth bool `json:"waiting_auth,omitempty"`
	// VersionStatus: current | outdated | unknown, comparando com a versão
	// do servidor (e o protocolo, se o agente conectou numa versão antiga).
	VersionStatus string `json:"version_status"`
}

// agentVersionStatus: versão do agente contra a do servidor; protocolo
// abaixo do atual também conta como desatualizado.
func agentVersionStatus(agentVer, serverVer string, connectedProto int) string {
	if connectedProto > 0 && connectedProto < proto.VersionMax {
		return agents.VersionOutdated
	}
	return agents.VersionStatus(agentVer, serverVer)
}

func (a *app) networkAgents(w http.ResponseWriter, r *http.Request) {
	list, err := a.o.Inventory.ServingAgents(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "agentes da rede", err)
		return
	}
	live := map[string]agents.AgentInfo{}
	if a.o.Agents != nil {
		for _, ag := range a.o.Agents.List() {
			live[ag.ID] = ag
		}
	}
	out := make([]AgentView, 0, len(list))
	for _, ag := range list {
		v := AgentView{AgentStatus: ag}
		if l, ok := live[ag.ID]; ok {
			v.Connected, v.Buffered = l.Connected, l.Buffered
			if l.Connected {
				v.Activity, v.NextScanAt, v.ScanIntervalSeconds = l.Activity, l.NextScanAt, l.ScanIntervalSeconds
				v.AutoScanPaused = l.AutoScanPaused
				if a.o.Control != nil {
					if v.WaitingAuth, err = a.o.Control.WaitingAuth(r.Context(), ag.ID); err != nil {
						a.internal(w, "autorização da rede do agente", err)
						return
					}
				}
				if l.Version != "" {
					v.Version = l.Version
				}
			}
		}
		pv := 0
		if l, ok := live[ag.ID]; ok && l.Connected {
			pv = l.Proto
		}
		v.VersionStatus = agentVersionStatus(v.Version, a.o.Version, pv)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": out, "server_version": a.o.Version})
}

func (a *app) runScan(w http.ResponseWriter, r *http.Request) {
	if a.o.Control == nil {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	reqs, err := a.o.Control.RunScan(r.Context(), netID)
	if errors.Is(err, control.ErrNoAgent) {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	if errors.Is(err, control.ErrNotAuthorized) {
		writeError(w, http.StatusConflict, "not_authorized")
		return
	}
	if err != nil {
		a.internal(w, "varrer agora", err)
		return
	}
	scans := make([]map[string]any, 0, len(reqs))
	for _, q := range reqs {
		scans = append(scans, map[string]any{"agent_id": q.AgentID, "scan_id": q.ScanID, "cidrs": q.CIDRs})
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "scan.requested",
		TargetType: "network", TargetID: netID, SourceIP: a.clientIP(r), Detail: map[string]any{"scans": scans}}); err != nil {
		a.o.Logger.Error("auditoria de scan.requested", "err", err)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"scans": reqs})
}

// probeNow: POST /api/networks/{id}/probe {"device_id": opcional}, a tela
// "Sondar portas". Sem device_id, sonda todos os aparelhos online da rede.
func (a *app) probeNow(w http.ResponseWriter, r *http.Request) {
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	var body struct {
		DeviceID string `json:"device_id"`
		// Mode: quick, standard ou deep (vazio = quick).
		Mode string `json:"mode"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad_json")
			return
		}
	}
	if !proto.ValidProbeMode(body.Mode) {
		writeError(w, http.StatusBadRequest, "bad_mode")
		return
	}
	body.Mode = cmp.Or(body.Mode, proto.ProbeModeQuick)
	if a.o.Control == nil {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	reqs, err := a.o.Control.ProbeNow(r.Context(), netID, body.DeviceID, body.Mode)
	switch {
	case errors.Is(err, control.ErrNoAgent):
		writeError(w, http.StatusConflict, "no_agent")
		return
	case errors.Is(err, control.ErrNoTargets):
		writeError(w, http.StatusConflict, "no_targets")
		return
	case errors.Is(err, control.ErrProbeRunning):
		writeError(w, http.StatusConflict, "probe_running")
		return
	case err != nil:
		a.internal(w, "sondar portas", err)
		return
	}
	detail := map[string]any{"probes": reqs, "mode": body.Mode}
	if body.DeviceID != "" {
		detail["device_id"] = body.DeviceID
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "probe.requested",
		TargetType: "network", TargetID: netID, SourceIP: a.clientIP(r), Detail: detail}); err != nil {
		a.o.Logger.Error("auditoria de probe.requested", "err", err)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"probes": reqs})
}

// HistoryLine é uma linha da linha do tempo de um aparelho. text está em
// PT-BR (textos do original); a UI traduz pelo dicionário do v0.8.5.
type HistoryLine struct {
	At     string `json:"at"`
	Kind   string `json:"kind"`
	Yellow bool   `json:"yellow,omitempty"`
	Text   string `json:"text"`
	Hint   string `json:"hint,omitempty"`
}

// history: GET /api/devices/{id}/history?period=24h|7d (padrão 24h).
func (a *app) history(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	net, err := a.o.Inventory.DeviceNetwork(r.Context(), id)
	if errors.Is(err, inventory.ErrNotFound) || (err == nil && !p.Can(net, authz.ActionViewNetwork)) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "rede do aparelho", err)
		return
	}
	period := 24 * time.Hour
	switch r.URL.Query().Get("period") {
	case "", "24h":
	case "7d":
		period = 7 * 24 * time.Hour
	default:
		writeError(w, http.StatusBadRequest, "bad_period")
		return
	}
	lines, err := a.o.Inventory.Timeline(r.Context(), id, a.o.Now().Add(-period))
	if err != nil {
		a.internal(w, "linha do tempo", err)
		return
	}
	out := make([]HistoryLine, 0, len(lines))
	// Mais recente primeiro, como a janela Histórico do original.
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		out = append(out, HistoryLine{At: l.At.UTC().Format(time.RFC3339), Kind: l.Kind, Yellow: l.Yellow, Text: l.Text, Hint: l.Hint})
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": out})
}

// uiPing é o intervalo de ping do WebSocket de UI; a cada ping a sessão é
// conferida de novo (logout ou usuário desativado fecham a conexão).
const uiPing = 30 * time.Second

// uiWebSocket: GET /api/ws. Envia control.Event em JSON quando uma varredura
// ou sondagem termina, ou um agente muda de estado, nas redes do usuário. A
// checagem de origem do coder/websocket recusa outros sites.
func (a *app) uiWebSocket(w http.ResponseWriter, r *http.Request) {
	if a.o.Broker == nil {
		writeError(w, http.StatusServiceUnavailable, "ws_unavailable")
		return
	}
	p := principalFrom(r.Context())
	var nets []string
	for _, n := range p.NetworkIDs() {
		if p.Can(n, authz.ActionViewNetwork) {
			nets = append(nets, n)
		}
	}
	cookie, _ := r.Cookie(SessionCookie)
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	sub := a.o.Broker.Subscribe(nets)
	defer sub.Close()

	ctx := conn.CloseRead(context.WithoutCancel(r.Context()))
	t := time.NewTicker(uiPing)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub.C:
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := wsjson.Write(wctx, conn, ev)
			cancel()
			if err != nil {
				return
			}
		case <-t.C:
			if _, err := a.o.Auth.Check(ctx, cookie.Value); err != nil {
				_ = conn.Close(websocket.StatusPolicyViolation, "sessão encerrada")
				return
			}
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}
