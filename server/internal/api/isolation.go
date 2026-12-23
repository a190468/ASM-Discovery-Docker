package api

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// GET /api/networks/{id}/isolation: tela Rede de visitantes (interface de
// visitantes do agente, último teste e o "não tem rede de visitantes").
func (a *app) isolation(w http.ResponseWriter, r *http.Request) {
	out, err := a.o.Inventory.Isolation(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "rede de visitantes", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type isolationRequest struct {
	// GuestName é o nome do Wi-Fi de visitantes (só para o registro).
	GuestName string `json:"guest_name"`
	// DetectOnly: só ver onde a interface de visitantes está.
	DetectOnly bool `json:"detect_only"`
}

const maxGuestText = 120

func cleanText(s string) (string, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "|", "/"))
	return s, utf8.RuneCountInString(s) <= maxGuestText
}

// POST /api/networks/{id}/isolation/test: manda o ISOLATION_TEST (ou só a
// detecção da interface) ao agente da rede.
func (a *app) runIsolation(w http.ResponseWriter, r *http.Request) {
	var req isolationRequest
	if !readBody(w, r, &req) {
		return
	}
	name, ok := cleanText(req.GuestName)
	if !ok {
		writeError(w, http.StatusBadRequest, "guest_name_too_long")
		return
	}
	if a.o.Control == nil {
		writeError(w, http.StatusConflict, "no_agent")
		return
	}
	netID := r.PathValue("id")
	res, err := a.o.Control.RunIsolation(r.Context(), netID, name, req.DetectOnly)
	switch {
	case errors.Is(err, inventory.ErrNoIsolationTargets):
		writeError(w, http.StatusConflict, "no_targets")
		return
	case errors.Is(err, inventory.ErrGuestNameNeeded):
		writeError(w, http.StatusConflict, "guest_name_needed")
		return
	case errors.Is(err, inventory.ErrWrongWiFi):
		writeError(w, http.StatusConflict, "wrong_wifi")
		return
	case errors.Is(err, control.ErrNoAgent):
		writeError(w, http.StatusConflict, "no_agent")
		return
	case err != nil:
		a.internal(w, "teste de isolamento", err)
		return
	}
	if !req.DetectOnly {
		p := principalFrom(r.Context())
		a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "isolation.test_requested", TargetType: "network",
			TargetID: netID, Detail: map[string]any{"guest_name": name, "test_id": res.TestID, "targets": res.Targets}})
	}
	writeJSON(w, http.StatusAccepted, res)
}

type guestNARequest struct {
	Reason string `json:"reason"`
}

// PUT /api/networks/{id}/isolation/not-applicable: "Não tem rede de
// visitantes?" (motivo vazio desfaz). Vai para a auditoria.
func (a *app) setGuestNA(w http.ResponseWriter, r *http.Request) {
	var req guestNARequest
	if !readBody(w, r, &req) {
		return
	}
	reason, ok := cleanText(req.Reason)
	if !ok {
		writeError(w, http.StatusBadRequest, "reason_too_long")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	if err := a.o.Inventory.SetGuestNA(r.Context(), netID, reason, p.Username); err != nil {
		a.internal(w, "rede de visitantes", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "isolation.not_applicable", TargetType: "network",
		TargetID: netID, Detail: map[string]any{"reason": reason}})
	w.WriteHeader(http.StatusNoContent)
}
