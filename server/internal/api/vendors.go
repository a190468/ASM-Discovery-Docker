package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/vendors"
)

// maxVendorImport limita a importação (oui.csv + mam.csv + oui36.csv ≈ 6 MB;
// o JSON escapa aspas e quebras de linha).
const maxVendorImport = 40 << 20

// canUpdateVendors: a base é do servidor inteiro (todas as redes), então só o
// dono do servidor ou quem é administrador de alguma rede pode trocá-la.
func canUpdateVendors(p *authz.Principal) bool {
	if p.IsOwner {
		return true
	}
	for _, r := range p.Roles {
		if r == authz.RoleAdmin {
			return true
		}
	}
	return false
}

// GET /api/vendors: a base em uso, os endereços de onde ela é baixada e se o
// usuário pode atualizar.
func (a *app) vendorsInfo(w http.ResponseWriter, r *http.Request) {
	if a.o.Vendors == nil {
		writeError(w, http.StatusServiceUnavailable, "vendors_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"info":         a.o.Vendors.Info(),
		"sources":      a.o.Vendors.Sources(),
		"can_update":   canUpdateVendors(principalFrom(r.Context())),
		"min_prefixes": vendors.MinPrefixes,
		"auto":         a.o.Vendors.Auto(),
		"auto_days":    int(vendors.AutoEvery.Hours() / 24),
	})
}

// PUT /api/vendors/auto {"enabled":bool}: liga ou desliga a atualização
// automática a cada 15 dias. Ligada, ela é a permissão para o servidor
// baixar sozinho das fontes que a janela mostra.
func (a *app) vendorsAuto(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	p := principalFrom(r.Context())
	st, err := a.o.Vendors.SetAuto(*req.Enabled, p.Username)
	if err != nil {
		a.internal(w, "atualização automática de fabricantes", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, Action: "oui.auto", TargetType: "server", TargetID: "oui",
		Detail: map[string]any{"enabled": *req.Enabled}})
	writeJSON(w, http.StatusOK, st)
}

func (a *app) vendorsGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.Vendors == nil {
			writeError(w, http.StatusServiceUnavailable, "vendors_unavailable")
			return
		}
		if !canUpdateVendors(principalFrom(r.Context())) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

// POST /api/vendors/download: baixa a base (IEEE; se falhar, a do projeto),
// troca e recalcula o fabricante dos aparelhos. Só com o clique de um admin.
func (a *app) vendorsDownload(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	res, err := a.o.Vendors.Download(ctx, p.Username)
	a.finishVendors(w, r, "download", res, err)
}

type vendorFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// POST /api/vendors/import {"files":[{"name","text"}]}: arquivos da IEEE ou do arp-scan.
func (a *app) vendorsImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Files []vendorFile `json:"files"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxVendorImport)).Decode(&req)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large")
		return
	case err != nil || len(req.Files) == 0 || len(req.Files) > 5:
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	files := make([]vendors.File, 0, len(req.Files))
	for _, f := range req.Files {
		name, ok := cleanField(f.Name)
		if !ok || !utf8.ValidString(f.Text) {
			writeError(w, http.StatusBadRequest, "bad_request")
			return
		}
		files = append(files, vendors.File{Name: name, Data: []byte(f.Text)})
	}
	res, err := a.o.Vendors.Import(files, principalFrom(r.Context()).Username)
	a.finishVendors(w, r, "import", res, err)
}

func (a *app) finishVendors(w http.ResponseWriter, r *http.Request, how string, res *vendors.Result, err error) {
	var invalid *vendors.ErrInvalid
	switch {
	case errors.Is(err, vendors.ErrBusy):
		writeError(w, http.StatusConflict, "busy")
		return
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "invalid", "message": invalid.Msg})
		return
	case err != nil:
		a.o.Logger.Warn("atualizar fabricantes", "how", how, "err", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "download_failed", "message": err.Error()})
		return
	}
	changed, err := a.o.Inventory.RecomputeVendors(r.Context(), a.o.Vendors)
	if err != nil {
		a.internal(w, "recalcular fabricantes", err)
		return
	}
	res.Changed = changed
	p := principalFrom(r.Context())
	a.audit(r, authz.Entry{ActorUserID: p.ID, Action: "oui.update", TargetType: "server", TargetID: "oui",
		Detail: map[string]any{"how": how, "origin": res.Info.Origin, "source": res.Info.Source, "prefixes": res.Info.Prefixes,
			"previous": res.Previous, "merged": res.Merged, "changed": changed, "ieee_error": res.IEEEError}})
	writeJSON(w, http.StatusOK, res)
}
