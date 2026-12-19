package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// maxDHCPBody limita o .txt enviado (uma tabela de 250 aparelhos tem ~30 KB).
const maxDHCPBody = 512 << 10

// GET /api/networks/{id}/dhcp: última comparação com a lista do roteador
// ({"last": null} se nunca foi feita).
func (a *app) dhcp(w http.ResponseWriter, r *http.Request) {
	last, err := a.o.Inventory.LastDHCPCompare(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "comparar com DHCP", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"last": last, "goal": inventory.DHCPGoal})
}

type dhcpRequest struct {
	FileName string `json:"file_name"`
	Text     string `json:"text"`
}

// POST /api/networks/{id}/dhcp/compare: cruza o texto copiado do painel do
// roteador com os aparelhos da rede e grava o resultado (critério 1 do Guia).
func (a *app) compareDHCP(w http.ResponseWriter, r *http.Request) {
	var req dhcpRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDHCPBody)).Decode(&req)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large")
		return
	case err != nil || !utf8.ValidString(req.Text):
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	name, ok := cleanField(req.FileName)
	if !ok {
		name = ""
	}
	entries := inventory.ParseDHCPList(req.Text)
	if len(entries) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "no_entries")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	res, err := a.o.Inventory.CompareDHCP(r.Context(), netID, entries, strings.TrimSpace(name), p.Username)
	if err != nil {
		a.internal(w, "comparar com DHCP", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "dhcp.compare", TargetType: "network", TargetID: netID,
		Detail: map[string]any{"file_name": res.FileName, "total": res.Total, "matched": res.Matched, "percent": res.Percent}})
	writeJSON(w, http.StatusOK, res)
}
