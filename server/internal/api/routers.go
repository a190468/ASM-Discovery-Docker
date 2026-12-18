package api

import (
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
)

// GET /api/networks/{id}/router: roteadores da rede com a última verificação
// (UPnP, regras de porta, DNS classificado, IP público).
func (a *app) routers(w http.ResponseWriter, r *http.Request) {
	out, err := a.o.Inventory.RouterInfos(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "roteador", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routers": out})
}

type routerCheckRequest struct {
	RouterID string `json:"router_id"`
	// PublicIP pede a consulta do IP público ao agente (api.ipify.org). O
	// agente só faz se a política local dele tiver internet_lookup_enabled.
	PublicIP bool `json:"public_ip"`
}

// POST /api/networks/{id}/router/check: "Verificar" da tela Roteador.
func (a *app) checkRouter(w http.ResponseWriter, r *http.Request) {
	var req routerCheckRequest
	if !readBody(w, r, &req) {
		return
	}
	if a.o.Control == nil {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	reqs, err := a.o.Control.CheckRouter(r.Context(), netID, req.RouterID, req.PublicIP)
	switch {
	case errors.Is(err, control.ErrNoRouter):
		writeError(w, http.StatusConflict, "no_router")
		return
	case errors.Is(err, control.ErrNoAgent):
		writeError(w, http.StatusConflict, "no_agent")
		return
	case err != nil:
		a.internal(w, "verificar roteador", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "router.check_requested", TargetType: "network",
		TargetID: netID, Detail: map[string]any{"checks": reqs, "public_ip": req.PublicIP}})
	writeJSON(w, http.StatusAccepted, map[string]any{"checks": reqs})
}
