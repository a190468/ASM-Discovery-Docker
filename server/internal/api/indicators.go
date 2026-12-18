package api

import "net/http"

// GET /api/networks/{id}/indicators: painel Indicadores. Com agente
// conectado agora (estado do hub, como na barra lateral), a foto de hoje é
// atualizada antes de responder; sem agente, só leitura.
func (a *app) indicators(w http.ResponseWriter, r *http.Request) {
	netID := r.PathValue("id")
	live := false
	if a.o.Agents != nil {
		list, err := a.o.Inventory.NetworkAgents(r.Context(), netID)
		if err != nil {
			a.internal(w, "indicadores", err)
			return
		}
		mine := map[string]bool{}
		for _, ag := range list {
			mine[ag.ID] = true
		}
		for _, ag := range a.o.Agents.List() {
			if ag.Connected && mine[ag.ID] {
				live = true
			}
		}
	}
	out, err := a.o.Inventory.Indicators(r.Context(), netID, live)
	if err != nil {
		a.internal(w, "indicadores", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
