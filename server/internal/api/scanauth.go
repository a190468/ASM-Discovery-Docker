package api

import (
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// ScanAuthView é uma rede em "Autorização da varredura".
type ScanAuthView struct {
	inventory.ScanAuthorization
	// Here: um agente conectado está nesta rede agora. De agente antigo, que
	// não diz onde está, vale a última rede que ele trouxe.
	Here bool `json:"here"`
}

// GET /api/networks/{id}/scan-auth: redes que os agentes do local já viram e a
// autorização de cada uma.
func (a *app) scanAuth(w http.ResponseWriter, r *http.Request) {
	netID := r.PathValue("id")
	list, err := a.o.Inventory.ScanAuthorizations(r.Context(), netID)
	if err != nil {
		a.internal(w, "autorizações de varredura", err)
		return
	}
	mine, err := a.o.Inventory.NetworkAgents(r.Context(), netID)
	if err != nil {
		a.internal(w, "agentes da rede", err)
		return
	}
	here, oldAgent := map[string]bool{}, map[string]bool{}
	if a.o.Agents != nil {
		ids := map[string]bool{}
		for _, ag := range mine {
			ids[ag.ID] = true
		}
		for _, ag := range a.o.Agents.List() {
			if ag.Connected && ids[ag.ID] {
				oldAgent[ag.ID] = !ag.ScanAuth
				for _, n := range ag.Networks {
					here[n.Key] = true
				}
			}
		}
	}
	out := make([]ScanAuthView, 0, len(list))
	for _, s := range list {
		out = append(out, ScanAuthView{ScanAuthorization: s, Here: here[s.Key] || oldAgent[s.AgentID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": out})
}

// PUT /api/networks/{id}/scan-auth: autoriza, nega ou retira a autorização. Para
// autorizar é preciso a declaração marcada, quem autorizou, como, e a resposta
// sobre o envio de dados à Anthropic.
func (a *app) setScanAuth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Keys         []string `json:"keys"`
		Allow        *bool    `json:"allow"`
		Declared     bool     `json:"declared"`
		Basis        string   `json:"basis"`
		AuthorizedBy string   `json:"authorized_by"`
		Reference    string   `json:"reference"`
		AIAllowed    *bool    `json:"ai_allowed"`
	}
	if !readBody(w, r, &req) {
		return
	}
	by, ok1 := cleanField(req.AuthorizedBy)
	ref, ok2 := cleanField(req.Reference)
	if req.Allow == nil || len(req.Keys) == 0 || len(req.Keys) > 64 || !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if *req.Allow {
		switch {
		case !req.Declared:
			writeError(w, http.StatusBadRequest, "not_declared")
			return
		case by == "" || !inventory.ValidBasis(req.Basis) || req.AIAllowed == nil:
			writeError(w, http.StatusBadRequest, "incomplete")
			return
		}
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	d := inventory.ScanDecision{Keys: req.Keys, Allow: *req.Allow, Basis: req.Basis, AuthorizedBy: by, Reference: ref,
		AIAllowed: req.AIAllowed != nil && *req.AIAllowed, UserID: p.ID, Username: p.Username, SourceIP: a.clientIP(r)}
	var err error
	if a.o.Control != nil {
		err = a.o.Control.DecideScan(r.Context(), netID, d)
	} else {
		err = a.o.Inventory.DecideScan(r.Context(), netID, d)
	}
	if errors.Is(err, inventory.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "gravar autorização de varredura", err)
		return
	}
	a.scanAuth(w, r)
}

// aiAllowed responde 409 ai_not_authorized se quem autorizou a varredura não
// autorizou mandar dados à Anthropic.
func (a *app) aiAllowed(w http.ResponseWriter, r *http.Request, deviceID string) bool {
	ok, err := a.o.Inventory.AIAllowed(r.Context(), deviceID)
	if err != nil {
		a.internal(w, "autorização de envio à IA", err)
		return false
	}
	if !ok {
		writeError(w, http.StatusConflict, "ai_not_authorized")
	}
	return ok
}
