package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// maxNotes limita o campo Notas (o único com várias linhas).
const maxNotes = 2000

var (
	purchaseISO = regexp.MustCompile(`^(\d{4})-(0[1-9]|1[0-2])$`)
	purchaseBR  = regexp.MustCompile(`^(0?[1-9]|1[0-2])/(\d{4})$`)
)

// editDeviceRequest: campos ausentes não mudam; "" volta ao detectado.
type editDeviceRequest struct {
	Name     *string `json:"name"`
	Type     *string `json:"type"`
	Room     *string `json:"room"`
	Owner    *string `json:"owner"`
	Purchase *string `json:"purchase"`
	Notes    *string `json:"notes"`
	// Criticality: high | medium | low; "" volta a "não informada".
	Criticality *string `json:"criticality"`
	Impact      *string `json:"impact"`
	Leak        *string `json:"leak"` // mesmos níveis de Criticality
	LeakData    *string `json:"leak_data"`
	Favorite    *bool   `json:"favorite"`
}

// normPurchase aceita AAAA-MM ou MM/AAAA e devolve AAAA-MM.
func normPurchase(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || purchaseISO.MatchString(s) {
		return s, true
	}
	if m := purchaseBR.FindStringSubmatch(s); m != nil {
		mm := m[1]
		if len(mm) == 1 {
			mm = "0" + mm
		}
		return m[2] + "-" + mm, true
	}
	return "", false
}

func cleanNotes(s string) (string, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	return s, utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxNotes && !strings.ContainsAny(s, "\x00\r")
}

// editDevice: PUT /api/devices/{id}. Janela "Editar" do aparelho. Pede a
// permissão de varrer a rede (scan.run) e grava device.edit na auditoria só
// com os campos que mudaram.
func (a *app) editDevice(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	net, ok := a.deviceOn(w, r, id, authz.ActionRunScan)
	if !ok {
		return
	}
	var req editDeviceRequest
	if !readBody(w, r, &req) {
		return
	}
	for _, f := range []struct {
		key string
		v   *string
	}{{"name", req.Name}, {"type", req.Type}, {"room", req.Room}, {"owner", req.Owner}, {"impact", req.Impact}, {"leak_data", req.LeakData}} {
		if f.v == nil {
			continue
		}
		v, ok := cleanField(*f.v)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_"+f.key)
			return
		}
		*f.v = v
	}
	if req.Purchase != nil {
		v, ok := normPurchase(*req.Purchase)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_purchase")
			return
		}
		req.Purchase = &v
	}
	if req.Notes != nil {
		v, ok := cleanNotes(*req.Notes)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_notes")
			return
		}
		req.Notes = &v
	}
	if req.Criticality != nil && !inventory.ValidCriticality(*req.Criticality) {
		writeError(w, http.StatusBadRequest, "bad_criticality")
		return
	}
	if req.Leak != nil && !inventory.ValidCriticality(*req.Leak) {
		writeError(w, http.StatusBadRequest, "bad_leak")
		return
	}
	changes, err := a.o.Inventory.EditDevice(r.Context(), id, inventory.EditInput{
		Name: req.Name, Type: req.Type, Room: req.Room, Owner: req.Owner, Purchase: req.Purchase, Notes: req.Notes,
		Criticality: req.Criticality, Impact: req.Impact, Leak: req.Leak, LeakData: req.LeakData, Favorite: req.Favorite})
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "editar aparelho", err)
		return
	}
	if len(changes) > 0 {
		a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "device.edit", TargetType: "device", TargetID: id,
			Detail: map[string]any{"changes": changes}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"changed": len(changes)})
}
