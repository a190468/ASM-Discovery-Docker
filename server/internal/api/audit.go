package api

import (
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

// AuditResponse é o corpo de GET /api/audit.
type AuditResponse struct {
	Entries []authz.AuditRow `json:"entries"`
	// NextBeforeID: passe como before_id para a página seguinte (0 = acabou).
	NextBeforeID int64              `json:"next_before_id"`
	Facets       *authz.AuditFacets `json:"facets,omitempty"`
}

func auditFilter(r *http.Request) (authz.AuditFilter, bool) {
	q := r.URL.Query()
	f := authz.AuditFilter{NetworkID: q.Get("network"), Action: q.Get("action"), UserID: q.Get("user"), From: q.Get("from"), To: q.Get("to")}
	for _, v := range []string{f.From, f.To} {
		if v == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return f, false
		}
	}
	if s := q.Get("before_id"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return f, false
		}
		f.BeforeID = n
	}
	return f, true
}

// GET /api/audit: tela de auditoria. Dono vê tudo; admin de local vê os seus.
func (a *app) auditLog(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	f, ok := auditFilter(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_filter")
		return
	}
	f.Limit = authz.AuditPageLimit
	rows, err := a.o.Auth.AuditLog(r.Context(), p, f)
	if errors.Is(err, authz.ErrAuditForbidden) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	resp := AuditResponse{Entries: rows}
	if len(rows) == f.Limit {
		resp.NextBeforeID = rows[len(rows)-1].ID
	}
	if r.URL.Query().Get("facets") == "1" {
		fc, err := a.o.Auth.AuditFacets(r.Context(), p)
		if err != nil {
			a.internal(w, "filtros da auditoria", err)
			return
		}
		resp.Facets = &fc
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/audit.csv: os mesmos filtros, até authz.AuditMaxLimit linhas. A
// própria exportação fica registrada (audit.export).
func (a *app) auditCSV(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	f, ok := auditFilter(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_filter")
		return
	}
	f.Limit = authz.AuditMaxLimit
	rows, err := a.o.Auth.AuditLog(r.Context(), p, f)
	if errors.Is(err, authz.ErrAuditForbidden) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: f.NetworkID, Action: "audit.export",
		SourceIP: a.clientIP(r), Detail: map[string]any{"rows": len(rows), "action": f.Action, "user": f.UserID, "from": f.From,
			"to": f.To}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="auditoria-`+time.Now().UTC().Format("2006-01-02")+`.csv"`)
	_, _ = w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	cw.UseCRLF = true
	_ = cw.Write([]string{"id", "data_utc", "usuario", "agente", "local", "acao", "alvo_tipo", "alvo", "ip_origem", "detalhe"})
	for _, x := range rows {
		_ = cw.Write([]string{strconv.FormatInt(x.ID, 10), x.CreatedAt, safeCell(x.Username), safeCell(firstNonEmpty(x.AgentName, x.AgentID)),
			safeCell(firstNonEmpty(x.NetworkName, x.NetworkID)), x.Action, x.TargetType, safeCell(x.TargetID), x.SourceIP,
			safeCell(string(x.Detail))})
	}
	cw.Flush()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// safeCell evita fórmula no Excel/LibreOffice: nomes e detalhes vêm de
// usuários e da rede (mesma regra do Exportar CSV da tela).
func safeCell(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}
