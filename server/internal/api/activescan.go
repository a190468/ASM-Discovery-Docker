package api

import (
	"errors"
	"net/http"
	"net/netip"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// Scan ativo com Claude (Marco 5, PR 4). O servidor conduz a conversa e o
// agente da rede executa as verificações. A tela lê o estado (GET), começa
// com a declaração de autorização (POST) e pode parar (POST .../stop). O
// andamento ao vivo chega pelo /api/ws (evento active_scan).

func (a *app) activeGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.ActiveScanner == nil || a.o.Control == nil || a.o.AI == nil {
			writeError(w, http.StatusServiceUnavailable, "ai_unavailable")
			return
		}
		next(w, r)
	}
}

func (a *app) findDevice(w http.ResponseWriter, r *http.Request, net, id string) (*inventory.Device, bool) {
	devs, err := a.o.Inventory.Devices(r.Context(), net)
	if err != nil {
		a.internal(w, "aparelhos", err)
		return nil, false
	}
	for i := range devs {
		if devs[i].ID == id {
			return &devs[i], true
		}
	}
	writeError(w, http.StatusNotFound, "not_found")
	return nil, false
}

// ActiveScanState é o que a tela precisa antes e durante o scan.
type ActiveScanState struct {
	// Blocker: por que não dá para começar agora ("" = pode). Um de:
	// not_private (sem IP local), is_agent (o próprio computador do agente),
	// ai_off, no_agent (nenhum agente conectado cobre o IP), kill_switch,
	// ai_not_authorized (quem autorizou a varredura não autorizou a IA).
	Blocker string               `json:"blocker"`
	IP      string               `json:"ip"`
	Agent   *control.ActiveAgent `json:"agent,omitempty"`
	AIReady bool                 `json:"ai_ready"`
	CanRun  bool                 `json:"can_run"`
	Run     *ai.ActiveView       `json:"run"`
}

func (a *app) activeState(r *http.Request, net string, d *inventory.Device) (ActiveScanState, error) {
	p := principalFrom(r.Context())
	st := ActiveScanState{IP: d.IP, CanRun: p.Can(net, authz.ActionActiveScan)}
	if v, err := a.o.ActiveScanner.Get(d.ID); err == nil {
		st.Run = &v
	}
	set, err := a.o.AI.Settings(r.Context(), false)
	if err != nil {
		return st, err
	}
	st.AIReady = set.Ready()
	ip, err := netip.ParseAddr(d.IP)
	switch {
	case err != nil || !ip.Is4() || !ip.IsPrivate():
		st.Blocker = "not_private"
		return st, nil
	case d.IsAgent:
		st.Blocker = "is_agent"
		return st, nil
	}
	ag, err := a.o.Control.ActiveAgentFor(r.Context(), net, d.IP)
	if errors.Is(err, control.ErrNoAgent) {
		st.Blocker = "no_agent"
	} else if err != nil {
		return st, err
	} else {
		st.Agent = &ag
		switch {
		case !ag.Connected:
			st.Blocker = "no_agent"
		case !ag.Enabled:
			st.Blocker = "kill_switch"
		}
	}
	if st.Blocker == "" && !st.AIReady {
		st.Blocker = "ai_off"
	}
	allowed, err := a.o.Inventory.AIAllowed(r.Context(), d.ID)
	if err != nil {
		return st, err
	}
	if !allowed {
		st.Blocker = "ai_not_authorized"
	}
	return st, nil
}

// GET /api/devices/{id}/active-scan
func (a *app) activeScanState(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	net, ok := a.deviceOn(w, r, id, authz.ActionViewNetwork)
	if !ok {
		return
	}
	d, ok := a.findDevice(w, r, net, id)
	if !ok {
		return
	}
	st, err := a.activeState(r, net, d)
	if err != nil {
		a.internal(w, "estado do scan ativo", err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// POST /api/devices/{id}/active-scan {"lang":"pt","authorized":true}
func (a *app) startActiveScan(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	net, ok := a.deviceOn(w, r, id, authz.ActionActiveScan)
	if !ok {
		return
	}
	var req struct {
		Lang       string `json:"lang"`
		Authorized bool   `json:"authorized"`
	}
	if !readBody(w, r, &req) {
		return
	}
	d, ok := a.findDevice(w, r, net, id)
	if !ok {
		return
	}
	st, err := a.activeState(r, net, d)
	if err != nil {
		a.internal(w, "estado do scan ativo", err)
		return
	}
	if st.Blocker != "" {
		writeError(w, http.StatusConflict, st.Blocker)
		return
	}
	ssdp, err := a.o.Inventory.SSDPServer(r.Context(), id)
	if err != nil {
		a.internal(w, "SSDP do aparelho", err)
		return
	}
	name := d.Name
	if name == "" {
		name = firstNonEmptyStr(d.Hostname, d.IP, d.MAC)
	}
	v, err := a.o.ActiveScanner.Start(r.Context(), p.ID, req.Lang, req.Authorized, ai.ActiveTarget{
		NetworkID: net, DeviceID: id, DeviceName: name, IP: d.IP, AgentID: st.Agent.AgentID, Dossier: dossierOf(*d, ssdp)})
	switch {
	case errors.Is(err, ai.ErrNotAuthorized):
		writeError(w, http.StatusBadRequest, "not_authorized")
	case errors.Is(err, ai.ErrAIOff):
		writeError(w, http.StatusConflict, "ai_off")
	case errors.Is(err, ai.ErrActiveBusy):
		writeError(w, http.StatusConflict, "busy")
	case errors.Is(err, ai.ErrActiveTooMany):
		writeError(w, http.StatusTooManyRequests, "too_many")
	case err != nil:
		a.internal(w, "começar scan ativo", err)
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

// POST /api/devices/{id}/active-scan/stop
func (a *app) stopActiveScan(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if _, ok := a.deviceOn(w, r, id, authz.ActionActiveScan); !ok {
		return
	}
	if err := a.o.ActiveScanner.Stop(r.Context(), id, p.ID); errors.Is(err, ai.ErrNoActiveRun) {
		writeError(w, http.StatusNotFound, "not_running")
		return
	} else if err != nil {
		a.internal(w, "parar scan ativo", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
