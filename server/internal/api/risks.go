package api

import (
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
)

// GET /api/networks/{id}/risks: tela "Riscos da rede" (achados abertos,
// contadores, última verificação, estado da consulta à internet).
func (a *app) risks(w http.ResponseWriter, r *http.Request) {
	v, err := a.o.Inventory.Risks(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "riscos", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /api/networks/{id}/risks/check: "Verificar agora" do Centro de Riscos.
func (a *app) checkRisks(w http.ResponseWriter, r *http.Request) {
	if a.o.Control == nil {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	reqs, err := a.o.Control.RunRisks(r.Context(), netID)
	switch {
	case errors.Is(err, control.ErrNoRiskTasks):
		writeError(w, http.StatusConflict, "nothing_to_check")
		return
	case errors.Is(err, control.ErrNoAgent):
		writeError(w, http.StatusConflict, "no_agent")
		return
	case err != nil:
		a.internal(w, "verificar riscos", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "risk.check_requested", TargetType: "network",
		TargetID: netID, Detail: map[string]any{"checks": reqs}})
	writeJSON(w, http.StatusAccepted, map[string]any{"checks": reqs})
}

type consentRequest struct {
	Allow *bool `json:"allow"`
}

// PUT /api/networks/{id}/risks/internet-consent: autoriza (ou nega) o envio
// do IP público da rede ao Shodan InternetDB. Só admin; fica na auditoria.
func (a *app) setInternetConsent(w http.ResponseWriter, r *http.Request) {
	var req consentRequest
	if !readBody(w, r, &req) {
		return
	}
	if req.Allow == nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	netID := r.PathValue("id")
	if err := a.o.Inventory.SetInternetConsent(r.Context(), netID, *req.Allow); err != nil {
		a.internal(w, "consentimento", err)
		return
	}
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "risk.internet_consent", TargetType: "network",
		TargetID: netID, Detail: map[string]any{"allow": *req.Allow}})
	writeJSON(w, http.StatusOK, map[string]any{"internet_consent": *req.Allow})
}
