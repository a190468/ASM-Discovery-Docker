package authz

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Tela de auditoria (Marco 2, PR 5). O dono do servidor vê tudo; quem é admin
// de um local vê só as entradas desses locais. Entradas sem local (login,
// parâmetros, chave da IA) são só do dono.

// ErrAuditForbidden: o usuário não é dono nem admin de nenhum local.
var ErrAuditForbidden = errors.New("sem acesso à auditoria")

// AuditMaxLimit é o tamanho máximo de uma página (e da exportação em CSV).
const (
	AuditPageLimit = 100
	AuditMaxLimit  = 20000
)

// AuditFilter são os filtros da tela. Vazio = sem filtro.
type AuditFilter struct {
	NetworkID string
	// Action: código exato ("router.moved") ou grupo terminado em ponto ("router.").
	Action string
	UserID string
	// From e To: instantes RFC 3339 (o navegador converte o dia local).
	From, To string
	// BeforeID pagina para trás (entradas com id menor).
	BeforeID int64
	Limit    int
}

// AuditRow é uma linha da auditoria com os nomes resolvidos.
type AuditRow struct {
	ID          int64           `json:"id"`
	CreatedAt   string          `json:"created_at"`
	UserID      string          `json:"user_id,omitempty"`
	Username    string          `json:"username,omitempty"`
	AgentID     string          `json:"agent_id,omitempty"`
	AgentName   string          `json:"agent_name,omitempty"`
	NetworkID   string          `json:"network_id,omitempty"`
	NetworkName string          `json:"network_name,omitempty"`
	Action      string          `json:"action"`
	TargetType  string          `json:"target_type,omitempty"`
	TargetID    string          `json:"target_id,omitempty"`
	SourceIP    string          `json:"source_ip,omitempty"`
	Detail      json.RawMessage `json:"detail,omitempty"`
}

// AuditFacets são as opções dos filtros (só o que o usuário pode ver).
type AuditFacets struct {
	Actions  []string      `json:"actions"`
	Users    []AuditUser   `json:"users"`
	Networks []NetworkName `json:"networks"`
}

// AuditUser é um usuário que aparece na auditoria.
type AuditUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// auditScope devolve o trecho WHERE que limita o que viewer enxerga.
func auditScope(viewer *Principal) (string, []any, error) {
	if viewer == nil {
		return "", nil, ErrAuditForbidden
	}
	if viewer.IsOwner {
		return "1 = 1", nil, nil
	}
	return `l.network_id IN (SELECT network_id FROM role_bindings WHERE user_id = ? AND role = 'admin')`, []any{viewer.ID}, nil
}

// CanAudit diz se o usuário abre a tela de auditoria.
func (s *Service) CanAudit(ctx context.Context, viewer *Principal) (bool, error) {
	if viewer == nil {
		return false, nil
	}
	if viewer.IsOwner {
		return true, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM role_bindings WHERE user_id = ? AND role = 'admin'`, viewer.ID).Scan(&n)
	return n > 0, err
}

// AuditLog lista a auditoria, da mais nova para a mais antiga.
func (s *Service) AuditLog(ctx context.Context, viewer *Principal, f AuditFilter) ([]AuditRow, error) {
	ok, err := s.CanAudit(ctx, viewer)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrAuditForbidden
	}
	scope, args, err := auditScope(viewer)
	if err != nil {
		return nil, err
	}
	where := []string{scope}
	if f.NetworkID != "" {
		where = append(where, "l.network_id = ?")
		args = append(args, f.NetworkID)
	}
	switch {
	case strings.HasSuffix(f.Action, "."):
		where = append(where, "substr(l.action, 1, ?) = ?")
		args = append(args, len(f.Action), f.Action)
	case f.Action != "":
		where = append(where, "l.action = ?")
		args = append(args, f.Action)
	}
	if f.UserID != "" {
		where = append(where, "l.actor_user_id = ?")
		args = append(args, f.UserID)
	}
	for _, c := range []struct {
		v, op string
	}{{f.From, ">="}, {f.To, "<"}} {
		if c.v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, c.v)
		if err != nil {
			return nil, err
		}
		where = append(where, "l.created_at "+c.op+" ?")
		args = append(args, store.FormatTime(t))
	}
	if f.BeforeID > 0 {
		where = append(where, "l.id < ?")
		args = append(args, f.BeforeID)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = AuditPageLimit
	}
	limit = min(limit, AuditMaxLimit)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT l.id, l.created_at, COALESCE(l.actor_user_id,''), COALESCE(u.username,''),
			COALESCE(l.actor_agent_id,''), COALESCE(a.hostname,''), COALESCE(l.network_id,''), COALESCE(n.name, x.name, ''), l.action,
			COALESCE(l.target_type,''), COALESCE(l.target_id,''), COALESCE(l.source_ip,''), COALESCE(l.detail_json,'')
		FROM audit_log l
		LEFT JOIN users u ON u.id = l.actor_user_id
		LEFT JOIN agents a ON a.id = l.actor_agent_id
		LEFT JOIN networks n ON n.id = l.network_id
		LEFT JOIN deleted_networks x ON x.network_id = l.network_id
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY l.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []AuditRow{}
	for rows.Next() {
		var r AuditRow
		var detail string
		if err := rows.Scan(&r.ID, &r.CreatedAt, &r.UserID, &r.Username, &r.AgentID, &r.AgentName, &r.NetworkID, &r.NetworkName,
			&r.Action, &r.TargetType, &r.TargetID, &r.SourceIP, &detail); err != nil {
			return nil, err
		}
		if detail != "" && json.Valid([]byte(detail)) {
			r.Detail = json.RawMessage(detail)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AuditFacets lista ações, usuários e locais que aparecem no que viewer vê.
func (s *Service) AuditFacets(ctx context.Context, viewer *Principal) (AuditFacets, error) {
	out := AuditFacets{Actions: []string{}, Users: []AuditUser{}, Networks: []NetworkName{}}
	ok, err := s.CanAudit(ctx, viewer)
	if err != nil {
		return out, err
	}
	if !ok {
		return out, ErrAuditForbidden
	}
	scope, args, err := auditScope(viewer)
	if err != nil {
		return out, err
	}
	q := func(sqlText string, scan func(*sql.Rows) error) error {
		rows, err := s.db.QueryContext(ctx, sqlText, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	if err := q(`SELECT DISTINCT l.action FROM audit_log l WHERE `+scope+` ORDER BY l.action`, func(r *sql.Rows) error {
		var a string
		err := r.Scan(&a)
		out.Actions = append(out.Actions, a)
		return err
	}); err != nil {
		return out, err
	}
	if err := q(`SELECT DISTINCT u.id, u.username FROM audit_log l JOIN users u ON u.id = l.actor_user_id WHERE `+scope+`
		ORDER BY u.username COLLATE NOCASE`, func(r *sql.Rows) error {
		var u AuditUser
		err := r.Scan(&u.ID, &u.Username)
		out.Users = append(out.Users, u)
		return err
	}); err != nil {
		return out, err
	}
	err = q(`SELECT DISTINCT n.id, n.name FROM audit_log l
		JOIN (SELECT id, name FROM networks UNION ALL SELECT network_id, name FROM deleted_networks) n ON n.id = l.network_id WHERE `+scope+`
		ORDER BY n.name COLLATE NOCASE`, func(r *sql.Rows) error {
		var n NetworkName
		err := r.Scan(&n.ID, &n.Name)
		out.Networks = append(out.Networks, n)
		return err
	})
	return out, err
}
