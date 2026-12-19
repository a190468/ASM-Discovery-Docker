package api

import (
	"encoding/json"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

type exportRequest struct {
	Kind   string `json:"kind"`   // devices | history
	Format string `json:"format"` // excel | standard
	Count  int    `json:"count"`
	Device string `json:"device,omitempty"`
}

// POST /api/networks/{id}/export: registra na auditoria que alguém baixou o
// inventário em CSV. O arquivo é montado no navegador, que já tem a lista e as
// traduções; os dados são os mesmos de GET /devices, que quem exporta já pode ver.
func (a *app) recordExport(w http.ResponseWriter, r *http.Request) {
	var req exportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.Kind != "devices" && req.Kind != "history" {
		writeError(w, http.StatusBadRequest, "bad_kind")
		return
	}
	if req.Format != "excel" && req.Format != "standard" {
		writeError(w, http.StatusBadRequest, "bad_format")
		return
	}
	if req.Count < 0 {
		req.Count = 0
	}
	dev, ok := cleanField(req.Device)
	if !ok {
		dev = ""
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	detail := map[string]any{"kind": req.Kind, "format": req.Format, "count": req.Count}
	if dev != "" {
		detail["device"] = dev
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "csv.export", TargetType: "network", TargetID: netID, Detail: detail})
	w.WriteHeader(http.StatusNoContent)
}
