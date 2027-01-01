package api

import (
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// ScanAuthView é uma rede em "Autorização da varredura".
type ScanAuthView struct {
	inventory.ScanAuthorization
	// Here: um agente conectado está nesta rede agora. De agente antigo, que
	// não diz onde está, vale a última rede que ele trouxe.
	Here bool `json:"here"`
	// KnownIn: redes do usuário que já têm este roteador. É só sugestão.
	KnownIn []inventory.NetworkRef `json:"known_in,omitempty"`
}

// ScanAuthResponse é o corpo de GET e PUT /api/networks/{id}/scan-auth.
type ScanAuthResponse struct {
	Networks []ScanAuthView `json:"networks"`
	// Elsewhere: os agentes desta rede estão ligados, mas em outra rede: nada
	// aqui está sendo varrido.
	Elsewhere bool `json:"elsewhere"`
	// PlacedIn é a rede em que ficou o roteador novo desta resposta.
	PlacedIn string `json:"placed_in,omitempty"`
}

// GET /api/networks/{id}/scan-auth: redes que os agentes do local já viram e a
// autorização de cada uma.
func (a *app) scanAuth(w http.ResponseWriter, r *http.Request) { a.writeScanAuth(w, r, "") }

func (a *app) writeScanAuth(w http.ResponseWriter, r *http.Request, placed string) {
	netID, userID := r.PathValue("id"), principalFrom(r.Context()).ID
	list, err := a.o.Inventory.ShownScanAuthorizations(r.Context(), userID, netID)
	if err != nil {
		a.internal(w, "autorizações de varredura", err)
		return
	}
	// Onde está cada agente conectado: (local do agente, chave).
	type seen struct{ home, key string }
	here, oldAgent, homes := map[seen]bool{}, map[string]bool{}, map[string]string{}
	serving, err := a.o.Inventory.ServingAgents(r.Context(), netID)
	if err != nil {
		a.internal(w, "agentes da rede", err)
		return
	}
	for _, ag := range serving {
		homes[ag.ID] = ag.NetworkID
	}
	known, inNet := false, false
	if a.o.Agents != nil {
		for _, ag := range a.o.Agents.List() {
			home, ok := homes[ag.ID]
			if !ag.Connected || !ok {
				continue
			}
			oldAgent[ag.ID] = !ag.ScanAuth
			fed, err := a.o.Inventory.FedKeys(r.Context(), netID, home)
			if err != nil {
				a.internal(w, "roteadores da rede", err)
				return
			}
			known = known || len(ag.Networks) > 0 && len(fed) > 0
			inNet = inNet || len(ag.Networks) == 0
			for _, n := range ag.Networks {
				here[seen{home, n.Key}] = true
				inNet = inNet || fed[n.Key]
			}
		}
	}
	out := ScanAuthResponse{Networks: make([]ScanAuthView, 0, len(list)), Elsewhere: known && !inNet, PlacedIn: placed}
	for _, s := range list {
		v := ScanAuthView{ScanAuthorization: s, Here: here[seen{s.NetworkID, s.Key}] || oldAgent[s.AgentID]}
		if s.Status == inventory.AuthPending || s.AskPlace {
			if v.KnownIn, err = a.o.Inventory.KnownNetworks(r.Context(), userID, s.NetworkID, s.Key); err != nil {
				a.internal(w, "redes com o mesmo roteador", err)
				return
			}
			v.AskPlace = v.AskPlace || len(v.KnownIn) > 0
		}
		out.Networks = append(out.Networks, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// placeReq é a resposta a "Que rede é esta?".
type placeReq struct {
	NewName   string `json:"new_name"`
	NetworkID string `json:"network_id"`
	Replaces  string `json:"replaces"`
}

// scanPlace confere a resposta. Criar a rede separada ou somar um roteador à
// rede do agente cabe a quem autoriza; mexer em outra rede, ou trocar um
// roteador (junta o histórico, sem volta), só ao admin da rede de destino.
func (a *app) scanPlace(w http.ResponseWriter, r *http.Request, req *placeReq, keys int) (*inventory.ScanPlace, bool) {
	if req == nil {
		return nil, true
	}
	if req.NetworkID == "" {
		name, ok := validSiteName(req.NewName)
		if !ok || req.Replaces != "" {
			writeError(w, http.StatusBadRequest, "bad_name")
			return nil, false
		}
		return &inventory.ScanPlace{NewName: name}, true
	}
	if req.NewName != "" || req.Replaces != "" && keys != 1 {
		writeError(w, http.StatusBadRequest, "bad_request")
		return nil, false
	}
	if req.NetworkID != r.PathValue("id") || req.Replaces != "" {
		role, err := a.o.Inventory.SiteRole(r.Context(), principalFrom(r.Context()).ID, req.NetworkID)
		if err != nil {
			a.internal(w, "papel na rede de destino", err)
			return nil, false
		}
		if role == "" {
			writeError(w, http.StatusNotFound, "not_found")
			return nil, false
		}
		if !authz.Role(role).Allows(authz.ActionManageNetwork) {
			writeError(w, http.StatusForbidden, "forbidden")
			return nil, false
		}
	}
	return &inventory.ScanPlace{NetworkID: req.NetworkID, ReplacesID: req.Replaces}, true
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
		// Place: de que rede é o roteador novo (ask_place na lista).
		Place *placeReq `json:"place"`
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
	place, ok := a.scanPlace(w, r, req.Place, len(req.Keys))
	if !ok {
		return
	}
	d := inventory.ScanDecision{Keys: req.Keys, Allow: *req.Allow, Basis: req.Basis, AuthorizedBy: by, Reference: ref,
		AIAllowed: req.AIAllowed != nil && *req.AIAllowed, Place: place, UserID: p.ID, Username: p.Username, SourceIP: a.clientIP(r)}
	var placed string
	var err error
	if a.o.Control != nil {
		placed, err = a.o.Control.DecideScan(r.Context(), netID, d)
	} else {
		placed, err = a.o.Inventory.DecideScan(r.Context(), netID, d)
	}
	switch {
	case errors.Is(err, inventory.ErrNotFound), errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrPlaceRequired):
		writeError(w, http.StatusConflict, "place_required")
		return
	case errors.Is(err, inventory.ErrRouterExists):
		writeError(w, http.StatusConflict, "router_exists")
		return
	case err != nil:
		a.internal(w, "gravar autorização de varredura", err)
		return
	}
	a.writeScanAuth(w, r, placed)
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
