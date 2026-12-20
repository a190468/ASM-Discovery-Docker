package api

import (
	"errors"
	"net/http"
	"slices"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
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
	if a.o.Firmware != nil {
		for i := range out {
			out[i].VulnsRunning = a.o.Firmware.Running(out[i].RouterID)
		}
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

type routerFirmwareRequest struct {
	RouterID string `json:"router_id"`
	Vendor   string `json:"vendor"`
	Model    string `json:"model"`
	Version  string `json:"version"`
}

// PUT /api/networks/{id}/router/firmware: versão do firmware (e, se o
// roteador não anuncia, fabricante e modelo) digitados pelo técnico.
func (a *app) setRouterFirmware(w http.ResponseWriter, r *http.Request) {
	var req routerFirmwareRequest
	if !readBody(w, r, &req) {
		return
	}
	if req.RouterID == "" {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	f, err := a.o.Inventory.SetRouterFirmware(r.Context(), netID, req.RouterID, p.ID,
		inventory.RouterFirmware{Vendor: req.Vendor, Model: req.Model, Version: req.Version})
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrBadFirmware):
		writeError(w, http.StatusBadRequest, "bad_field")
		return
	case err != nil:
		a.internal(w, "firmware do roteador", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "router.firmware_set", TargetType: "router",
		TargetID: req.RouterID, Detail: map[string]any{"vendor": f.Vendor, "model": f.Model, "version": f.Version}})
	writeJSON(w, http.StatusOK, map[string]any{"firmware": f})
}

// GET /api/networks/{id}/router/vulns/preview?router_id=: o que vai sair do
// servidor (nome do modelo para o NVD, download do catálogo KEV). A tela
// mostra isso e só chama o POST depois do clique em Consultar.
func (a *app) routerVulnsPreview(w http.ResponseWriter, r *http.Request) {
	if a.o.Firmware == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	p, err := a.o.Firmware.Preview(r.Context(), r.PathValue("id"), r.URL.Query().Get("router_id"))
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "prévia da busca de falhas", err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

type routerVulnsRequest struct {
	RouterID string `json:"router_id"`
}

// POST /api/networks/{id}/router/vulns: "Consultar" na janela de confirmação.
// Responde 202 e a busca segue em segundo plano (vulns_running no GET /router).
func (a *app) routerVulnsStart(w http.ResponseWriter, r *http.Request) {
	if a.o.Firmware == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	var req routerVulnsRequest
	if !readBody(w, r, &req) {
		return
	}
	netID := r.PathValue("id")
	pv, err := a.o.Firmware.Start(r.Context(), netID, req.RouterID)
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, fwvuln.ErrNoModel):
		writeError(w, http.StatusConflict, "no_model")
		return
	case errors.Is(err, fwvuln.ErrRunning):
		writeError(w, http.StatusConflict, "running")
		return
	case err != nil:
		a.internal(w, "busca de falhas do firmware", err)
		return
	}
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "router.vulns_lookup", TargetType: "router",
		TargetID: req.RouterID, Detail: map[string]any{"queries": pv.Queries, "nvd_host": pv.NVDHost, "kev_hosts": pv.KEVHosts,
			"version": pv.Version}})
	writeJSON(w, http.StatusAccepted, pv)
}
