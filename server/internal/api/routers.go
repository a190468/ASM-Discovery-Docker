package api

import (
	"errors"
	"net/http"
	"slices"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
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

type expectedDNSRequest struct {
	RouterID string   `json:"router_id"`
	IPs      []string `json:"ips"`
}

// POST /api/networks/{id}/router/expected-dns: "Marcar como esperado" na caixa
// DNS. O técnico confirmou no painel (ou com o provedor) que o DNS é legítimo;
// o achado dns_unknown desses IPs é resolvido na hora.
func (a *app) addExpectedDNS(w http.ResponseWriter, r *http.Request) {
	var req expectedDNSRequest
	if !readBody(w, r, &req) {
		return
	}
	if req.RouterID == "" || len(req.IPs) == 0 || len(req.IPs) > 16 {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	netID := r.PathValue("id")
	list, err := a.o.Inventory.AddExpectedDNS(r.Context(), netID, req.RouterID, req.IPs)
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrBadIP):
		writeError(w, http.StatusBadRequest, "bad_field")
		return
	case err != nil:
		a.internal(w, "dns esperado", err)
		return
	}
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "router.dns_expected", TargetType: "router",
		TargetID: req.RouterID, Detail: map[string]any{"ips": req.IPs}})
	writeJSON(w, http.StatusOK, map[string]any{"expected_dns": list})
}

type routerManualRequest struct {
	RouterID string `json:"router_id"`
	Item     string `json:"item"`
	Checked  bool   `json:"checked"`
}

// PUT /api/networks/{id}/router/manual: "Confirmar à mão no painel" (WPS
// desligado, Wi-Fi em WPA2/WPA3).
func (a *app) setRouterManual(w http.ResponseWriter, r *http.Request) {
	var req routerManualRequest
	if !readBody(w, r, &req) {
		return
	}
	if req.RouterID == "" || !slices.Contains(inventory.RouterManualItems, req.Item) {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	netID := r.PathValue("id")
	at, err := a.o.Inventory.SetRouterManual(r.Context(), netID, req.RouterID, req.Item, req.Checked)
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "conferência manual", err)
		return
	}
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "router.manual_check", TargetType: "router",
		TargetID: req.RouterID, Detail: map[string]any{"item": req.Item, "checked": req.Checked}})
	writeJSON(w, http.StatusOK, map[string]any{"item": req.Item, "checked_at": at})
}
