package api

import (
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/priority"
)

// GET /api/networks/{id}/priorities: a fila, calculada na hora com o que está
// guardado, e o que a próxima atualização vai pedir à internet.
func (a *app) priorities(w http.ResponseWriter, r *http.Request) {
	if a.o.Priority == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	v, err := a.o.Priority.Queue(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "fila de prioridades", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /api/networks/{id}/priorities/refresh: busca os dados públicos das CVEs
// da fila, depois que o técnico confirmou o que sai. Fica na auditoria.
func (a *app) refreshPriorities(w http.ResponseWriter, r *http.Request) {
	if a.o.Priority == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	netID := r.PathValue("id")
	due, err := a.o.Priority.Refresh(r.Context(), netID)
	switch {
	case errors.Is(err, priority.ErrRunning):
		writeError(w, http.StatusConflict, "running")
		return
	case errors.Is(err, priority.ErrUpToDate):
		writeError(w, http.StatusConflict, "up_to_date")
		return
	case err != nil:
		a.internal(w, "atualizar dados das CVEs", err)
		return
	}
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "priority.refresh", TargetType: "network", TargetID: netID,
		Detail: map[string]any{"cves": due.CVEs, "record_host": due.RecordHost, "epss": due.EPSS, "epss_host": due.EPSSHost, "kev_hosts": due.KEVHosts}})
	writeJSON(w, http.StatusAccepted, due)
}
