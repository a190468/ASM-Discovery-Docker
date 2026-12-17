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

// Aparelhos autorizados (Marco 3). Leitura com network.view; toda mudança
// exige devices.approve (admin da rede) e vai para o audit_log.

// maxField limita os campos de texto livre (nome, responsável, observação).
const maxField = 200

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

// cleanField apara e valida um campo de texto livre.
func cleanField(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxField && !strings.ContainsAny(s, "\x00\r\n")
}

// GET /api/networks/{id}/approvals
func (a *app) approvals(w http.ResponseWriter, r *http.Request) {
	out, err := a.o.Inventory.Approvals(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "aparelhos autorizados", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type approveAllRequest struct {
	ApprovedBy string `json:"approved_by"`
	Technician string `json:"technician"`
	Note       string `json:"note"`
}

// POST /api/networks/{id}/approvals/baseline: "Aprovar todos os atuais".
func (a *app) approveAll(w http.ResponseWriter, r *http.Request) {
	var req approveAllRequest
	if !readBody(w, r, &req) {
		return
	}
	var ok1, ok2, ok3 bool
	req.ApprovedBy, ok1 = cleanField(req.ApprovedBy)
	req.Technician, ok2 = cleanField(req.Technician)
	req.Note, ok3 = cleanField(req.Note)
	if !ok1 || !ok2 || !ok3 {
		writeError(w, http.StatusBadRequest, "bad_field")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	n, err := a.o.Inventory.ApproveAll(r.Context(), netID, inventory.ApproveInput{
		ApprovedBy: req.ApprovedBy, Technician: req.Technician, Note: req.Note, ActorUserID: p.ID})
	if err != nil {
		a.internal(w, "aprovar todos", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "approval.baseline", TargetType: "network", TargetID: netID,
		Detail: map[string]any{"device_count": n, "approved_by": req.ApprovedBy, "technician": req.Technician, "note": req.Note}})
	writeJSON(w, http.StatusOK, map[string]int{"device_count": n})
}

type setApprovalRequest struct {
	Status    string  `json:"status"` // authorized | unrecognized | removed
	DecidedBy string  `json:"decided_by"`
	Note      string  `json:"note"`
	Name      *string `json:"name,omitempty"`
	Owner     *string `json:"owner,omitempty"`
}

// POST /api/devices/{id}/approval: autorizar, "não reconheço" ou retirar.
func (a *app) setApproval(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	net, ok := a.deviceOn(w, r, id, authz.ActionApproveDevices)
	if !ok {
		return
	}
	var req setApprovalRequest
	if !readBody(w, r, &req) {
		return
	}
	var ok1, ok2 bool
	req.DecidedBy, ok1 = cleanField(req.DecidedBy)
	req.Note, ok2 = cleanField(req.Note)
	for _, f := range []*string{req.Name, req.Owner} {
		if f != nil {
			v, ok := cleanField(*f)
			if !ok {
				ok1 = false
			}
			*f = v
		}
	}
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "bad_field")
		return
	}
	// Como no original: autorizar pede nome e responsável.
	if req.Status == inventory.ApprovalAuthorized && (req.Name == nil || *req.Name == "" || req.Owner == nil || *req.Owner == "") {
		writeError(w, http.StatusBadRequest, "name_owner_required")
		return
	}
	if req.Status != inventory.ApprovalAuthorized {
		req.Name, req.Owner = nil, nil
	}
	old, err := a.o.Inventory.SetApproval(r.Context(), id, inventory.SetApprovalInput{
		Status: req.Status, DecidedBy: req.DecidedBy, Note: req.Note, ActorUserID: p.ID, Name: req.Name, Owner: req.Owner})
	switch {
	case errors.Is(err, inventory.ErrConflict):
		writeError(w, http.StatusBadRequest, "bad_status")
		return
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "decisão de aprovação", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "device.approval", TargetType: "device", TargetID: id,
		Detail: map[string]any{"from": old, "to": req.Status, "decided_by": req.DecidedBy, "note": req.Note}})
	w.WriteHeader(http.StatusNoContent)
}

type mergeRequest struct {
	From string   `json:"from"` // registro novo (some)
	To   string   `json:"to"`   // registro antigo (fica)
	Why  []string `json:"why"`
}

// POST /api/networks/{id}/merges: junta from em to.
func (a *app) merge(w http.ResponseWriter, r *http.Request) {
	var req mergeRequest
	if !readBody(w, r, &req) {
		return
	}
	if len(req.Why) > 16 {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	err := a.o.Inventory.MergeDevices(r.Context(), netID, inventory.MergeInput{From: req.From, To: req.To, Why: req.Why, ActorUserID: p.ID})
	switch {
	case errors.Is(err, inventory.ErrConflict):
		writeError(w, http.StatusBadRequest, "bad_merge")
		return
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "mesclar", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "device.merge", TargetType: "device", TargetID: req.To,
		Detail: map[string]any{"from": req.From, "to": req.To, "why": req.Why}})
	w.WriteHeader(http.StatusNoContent)
}

type rejectRequest struct {
	A string `json:"a"`
	B string `json:"b"`
}

// POST /api/networks/{id}/merge-rejects: "São diferentes".
func (a *app) rejectMerge(w http.ResponseWriter, r *http.Request) {
	var req rejectRequest
	if !readBody(w, r, &req) {
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	err := a.o.Inventory.RejectMerge(r.Context(), netID, req.A, req.B, p.ID)
	switch {
	case errors.Is(err, inventory.ErrConflict):
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "recusar mesclagem", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "device.merge_reject", TargetType: "device", TargetID: req.A,
		Detail: map[string]any{"a": req.A, "b": req.B}})
	w.WriteHeader(http.StatusNoContent)
}

// deviceOn confere a rede do aparelho e o papel do usuário nela. Aparelho de
// rede sem papel responde 404 (não revela que existe); papel sem a ação, 403.
func (a *app) deviceOn(w http.ResponseWriter, r *http.Request, id string, action authz.Action) (string, bool) {
	p := principalFrom(r.Context())
	net, err := a.o.Inventory.DeviceNetwork(r.Context(), id)
	if errors.Is(err, inventory.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return "", false
	}
	if err != nil {
		a.internal(w, "rede do aparelho", err)
		return "", false
	}
	if _, ok := p.Roles[net]; !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return "", false
	}
	if !p.Can(net, action) {
		writeError(w, http.StatusForbidden, "forbidden")
		return "", false
	}
	return net, true
}

// audit grava a ação; falha de auditoria vai para o log sem desfazer a ação
// (mesmo padrão do "Varrer agora").
func (a *app) audit(r *http.Request, e authz.Entry) {
	e.SourceIP = a.clientIP(r)
	if err := a.o.Auth.Audit(r.Context(), e); err != nil {
		a.o.Logger.Error("auditoria", "action", e.Action, "err", err)
	}
}
