package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// Guia do técnico (Marco 4, PR 2). Ver o Guia é de qualquer papel na rede;
// pular, marcar as senhas e concluir pedem a ação guide.run (admin e técnico).

// guideText apara um motivo ou texto livre: uma linha, até 300 caracteres.
func guideText(s string) (string, bool) {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "|", "/")), " ")
	return s, utf8.ValidString(s) && utf8.RuneCountInString(s) <= inventory.GuideMaxText
}

// GET /api/networks/{id}/guide
func (a *app) guide(w http.ResponseWriter, r *http.Request) {
	g, err := a.o.Inventory.Guide(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "guia do técnico", err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

type guideSkipRequest struct {
	Step   int    `json:"step"`
	Reason string `json:"reason"` // vazio = retomar
}

// PUT /api/networks/{id}/guide/skip: "Pular…" com motivo ou "Retomar".
func (a *app) setGuideSkip(w http.ResponseWriter, r *http.Request) {
	var req guideSkipRequest
	if !readBody(w, r, &req) {
		return
	}
	reason, ok := guideText(req.Reason)
	if !ok {
		writeError(w, http.StatusBadRequest, "reason_too_long")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	err := a.o.Inventory.SetGuideSkip(r.Context(), netID, req.Step, reason, p.Username)
	switch {
	case errors.Is(err, inventory.ErrGuideStep):
		writeError(w, http.StatusConflict, "bad_step")
		return
	case err != nil:
		a.internal(w, "guia do técnico", err)
		return
	}
	action := "guide.skip"
	if reason == "" {
		action = "guide.resume"
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: action, TargetType: "network", TargetID: netID,
		Detail: map[string]any{"step": req.Step, "reason": reason}})
	w.WriteHeader(http.StatusNoContent)
}

type guideMarkRequest struct {
	Text string `json:"text"` // o que foi conferido; vazio = desmarcar
}

// PUT /api/networks/{id}/guide/passwords: "Senhas de fábrica trocadas" (vale 30 dias).
func (a *app) setGuideMark(w http.ResponseWriter, r *http.Request) {
	var req guideMarkRequest
	if !readBody(w, r, &req) {
		return
	}
	text, ok := guideText(req.Text)
	if !ok {
		writeError(w, http.StatusBadRequest, "text_too_long")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	if err := a.o.Inventory.SetGuideMark(r.Context(), netID, text, p.Username); err != nil {
		a.internal(w, "guia do técnico", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "guide.passwords", TargetType: "network", TargetID: netID,
		Detail: map[string]any{"text": text}})
	w.WriteHeader(http.StatusNoContent)
}

type guideConcludeRequest struct {
	Technician string `json:"technician"`
	Client     string `json:"client"`
	Reason     string `json:"reason"`
}

// POST /api/networks/{id}/guide/conclude: "Concluir verificação". Com
// critério pendente exige motivo (422 reason_required). Grava a foto que o
// relatório imprime.
func (a *app) concludeGuide(w http.ResponseWriter, r *http.Request) {
	var req guideConcludeRequest
	if !readBody(w, r, &req) {
		return
	}
	reason, ok1 := guideText(req.Reason)
	tech, ok2 := cleanField(req.Technician)
	client, ok3 := cleanField(req.Client)
	if !ok1 || !ok2 || !ok3 {
		writeError(w, http.StatusBadRequest, "field_too_long")
		return
	}
	netID := r.PathValue("id")
	p := principalFrom(r.Context())
	run, g, err := a.o.Inventory.ConcludeGuide(r.Context(), netID, inventory.ConcludeInput{UserID: p.ID, Username: p.Username,
		Technician: tech, Client: client, Reason: reason})
	switch {
	case errors.Is(err, inventory.ErrGuideReason):
		writeError(w, http.StatusUnprocessableEntity, "reason_required")
		return
	case err != nil:
		a.internal(w, "guia do técnico", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, NetworkID: netID, Action: "guide.conclude", TargetType: "network", TargetID: netID,
		Detail: map[string]any{"run_id": run.ID, "result": strconv.Itoa(run.OKCount) + "/" + strconv.Itoa(run.Total),
			"exceptions": run.Exceptions, "reason": run.Reason, "technician": run.Technician, "client": run.Client}})
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "snapshot": g})
}

// GET /api/networks/{id}/guide/runs: verificações concluídas, da mais recente.
func (a *app) guideRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := a.o.Inventory.GuideRuns(r.Context(), r.PathValue("id"), 50)
	if err != nil {
		a.internal(w, "guia do técnico", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

// GET /api/networks/{id}/guide/runs/{run}: uma verificação e a foto dela
// ("latest" = a mais recente).
func (a *app) guideRun(w http.ResponseWriter, r *http.Request) {
	var id int64
	if v := r.PathValue("run"); v != "latest" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		id = n
	}
	run, g, err := a.o.Inventory.GuideSnapshot(r.Context(), r.PathValue("id"), id)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "guia do técnico", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "snapshot": g})
}

// GET /api/networks/{id}/guide/runs/{run}/report?lang=pt|en[&download=1]:
// relatório A4 da verificação, em HTML autocontido, montado com a foto da
// conclusão. A página não tem script; a própria interface a mostra num
// iframe do mesmo servidor para imprimir ou salvar em PDF.
func (a *app) guideReport(w http.ResponseWriter, r *http.Request) {
	var id int64
	if v := r.PathValue("run"); v != "latest" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		id = n
	}
	run, g, err := a.o.Inventory.GuideSnapshot(r.Context(), r.PathValue("id"), id)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "relatório do guia", err)
		return
	}
	lang := inventory.ReportLang(r.URL.Query().Get("lang"))
	version := a.o.Version
	if version == "" {
		version = "dev"
	}
	body, err := a.o.Inventory.GuideReportHTML(run, g, lang, version, a.o.Now())
	if err != nil {
		a.internal(w, "relatório do guia", err)
		return
	}
	h := w.Header()
	// Só estilo embutido: nada de script, imagem externa ou formulário. O
	// iframe da pré-visualização é do mesmo servidor.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	if r.URL.Query().Get("download") == "1" {
		h.Set("Content-Disposition", `attachment; filename="`+inventory.ReportFileName(run, lang)+`"`)
	}
	_, _ = w.Write(body) //nolint:gosec // G705: body vem do html/template, que escapa todo texto.
}
