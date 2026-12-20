package authz

import (
	"context"
	"database/sql"
	"errors"
	"sort"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Gestão de usuários pela tela "Usuários e acesso" (só o dono do servidor).
// O dono cria a conta com uma senha inicial e um papel por rede; a pessoa
// entra e troca a senha antes de usar o app (must_change_password). O dono
// não edita, desativa nem redefine outro dono pela tela: isso fica na linha
// de comando, para ninguém se trancar fora do servidor.

// Erros da gestão de usuários.
var (
	ErrUserNotFound   = errors.New("usuário não encontrado")
	ErrOwnerProtected = errors.New("o dono do servidor só muda pela linha de comando")
	ErrNoRoles        = errors.New("escolha o papel em pelo menos uma rede")
	ErrUnknownNetwork = errors.New("rede desconhecida")
	ErrBadRole        = errors.New("papel inválido")
	ErrWrongPassword  = errors.New("senha atual incorreta")
	ErrSamePassword   = errors.New("a senha nova precisa ser diferente da atual")
)

// UserInfo é uma linha da lista de usuários.
type UserInfo struct {
	ID                 string          `json:"id"`
	Username           string          `json:"username"`
	IsOwner            bool            `json:"is_owner"`
	Disabled           bool            `json:"disabled"`
	MustChangePassword bool            `json:"must_change_password"`
	CreatedAt          string          `json:"created_at"`
	LastLoginAt        string          `json:"last_login_at,omitempty"`
	Roles              map[string]Role `json:"roles"`
}

// NetworkName é uma rede ativa (para escolher o papel em cada uma).
type NetworkName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Networks lista as redes não arquivadas, em ordem de criação.
func (s *Service) Networks(ctx context.Context) ([]NetworkName, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM networks WHERE archived = 0 ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []NetworkName{}
	for rows.Next() {
		var n NetworkName
		if err := rows.Scan(&n.ID, &n.Name); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListUsers devolve todos os usuários: donos primeiro, depois por nome.
func (s *Service) ListUsers(ctx context.Context) ([]UserInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, is_owner, disabled, must_change_password, created_at,
		COALESCE(last_login_at, '') FROM users`)
	if err != nil {
		return nil, err
	}
	out := []UserInfo{}
	idx := map[string]int{}
	for rows.Next() {
		u := UserInfo{Roles: map[string]Role{}}
		if err := rows.Scan(&u.ID, &u.Username, &u.IsOwner, &u.Disabled, &u.MustChangePassword, &u.CreatedAt, &u.LastLoginAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		idx[u.ID] = len(out)
		out = append(out, u)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rb, err := s.db.QueryContext(ctx, `SELECT b.user_id, b.network_id, b.role FROM role_bindings b
		JOIN networks n ON n.id = b.network_id WHERE n.archived = 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rb.Close() }()
	for rb.Next() {
		var uid, nid, role string
		if err := rb.Scan(&uid, &nid, &role); err != nil {
			return nil, err
		}
		if i, ok := idx[uid]; ok {
			out[i].Roles[nid] = Role(role)
		}
	}
	if err := rb.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsOwner != out[j].IsOwner {
			return out[i].IsOwner
		}
		return out[i].Username < out[j].Username
	})
	return out, nil
}

// checkRoles confere que há ao menos um papel, que todos são válidos e que as
// redes existem (e não estão arquivadas).
func checkRoles(ctx context.Context, tx *sql.Tx, roles map[string]Role) error {
	if len(roles) == 0 {
		return ErrNoRoles
	}
	for nid, r := range roles {
		if !r.Valid() {
			return ErrBadRole
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM networks WHERE id = ? AND archived = 0`, nid).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrUnknownNetwork
		}
	}
	return nil
}

// targetUser lê o usuário alvo e recusa donos.
func targetUser(ctx context.Context, tx *sql.Tx, id string) (username string, err error) {
	var owner bool
	err = tx.QueryRowContext(ctx, `SELECT username, is_owner FROM users WHERE id = ?`, id).Scan(&username, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", err
	}
	if owner {
		return "", ErrOwnerProtected
	}
	return username, nil
}

// CreateUser cria um usuário comum com a senha inicial e um papel por rede.
// Ele troca a senha no primeiro acesso.
func (s *Service) CreateUser(ctx context.Context, actor *Principal, sourceIP, username, password string, roles map[string]Role) (*UserInfo, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return nil, err
	}
	now := s.nowStr()
	u := &UserInfo{ID: proto.NewID("usr"), Username: username, MustChangePassword: true, CreatedAt: now, Roles: roles}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := checkRoles(ctx, tx, roles); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ?`, username).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return ErrUserExists
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, is_owner, must_change_password, created_at)
			VALUES (?, ?, ?, 0, 1, ?)`, u.ID, username, hash, now); err != nil {
			return err
		}
		if err := audit(ctx, tx, now, Entry{ActorUserID: actor.ID, Action: "user.created", TargetType: "user", TargetID: u.ID,
			SourceIP: sourceIP, Detail: map[string]any{"username": username}}); err != nil {
			return err
		}
		for _, nid := range sortedKeys(roles) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at, granted_by) VALUES (?, ?, ?, ?, ?)`,
				u.ID, nid, roles[nid], now, actor.ID); err != nil {
				return err
			}
			if err := audit(ctx, tx, now, Entry{ActorUserID: actor.ID, NetworkID: nid, Action: "role.granted", TargetType: "user",
				TargetID: u.ID, SourceIP: sourceIP, Detail: map[string]any{"role": roles[nid]}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// SetUserRoles troca os papéis de um usuário comum: redes fora do mapa ficam
// sem acesso. Cada mudança vai para a auditoria.
func (s *Service) SetUserRoles(ctx context.Context, actor *Principal, sourceIP, userID string, roles map[string]Role) error {
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := targetUser(ctx, tx, userID); err != nil {
			return err
		}
		if err := checkRoles(ctx, tx, roles); err != nil {
			return err
		}
		cur := map[string]Role{}
		rows, err := tx.QueryContext(ctx, `SELECT network_id, role FROM role_bindings WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n, r string
			if err := rows.Scan(&n, &r); err != nil {
				_ = rows.Close()
				return err
			}
			cur[n] = Role(r)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, nid := range sortedKeys(cur) {
			if _, keep := roles[nid]; keep {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE user_id = ? AND network_id = ?`, userID, nid); err != nil {
				return err
			}
			if err := audit(ctx, tx, now, Entry{ActorUserID: actor.ID, NetworkID: nid, Action: "role.revoked", TargetType: "user",
				TargetID: userID, SourceIP: sourceIP, Detail: map[string]any{"role": cur[nid]}}); err != nil {
				return err
			}
		}
		for _, nid := range sortedKeys(roles) {
			old, had := cur[nid]
			if had && old == roles[nid] {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at, granted_by) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(user_id, network_id) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at, granted_by = excluded.granted_by`,
				userID, nid, roles[nid], now, actor.ID); err != nil {
				return err
			}
			d := map[string]any{"role": roles[nid]}
			if had {
				d["from"] = old
			}
			if err := audit(ctx, tx, now, Entry{ActorUserID: actor.ID, NetworkID: nid, Action: "role.granted", TargetType: "user",
				TargetID: userID, SourceIP: sourceIP, Detail: d}); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetUserDisabled desativa (derruba as sessões na hora) ou reativa um usuário
// comum. O histórico do que a pessoa fez continua na auditoria.
func (s *Service) SetUserDisabled(ctx context.Context, actor *Principal, sourceIP, userID string, disabled bool) error {
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := targetUser(ctx, tx, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, userID); err != nil {
			return err
		}
		action := "user.enabled"
		if disabled {
			action = "user.disabled"
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
				return err
			}
		}
		return audit(ctx, tx, now, Entry{ActorUserID: actor.ID, Action: action, TargetType: "user", TargetID: userID, SourceIP: sourceIP})
	})
}

// ResetUserPassword define uma senha nova para um usuário comum (esqueceu a
// senha): derruba as sessões, desbloqueia o login e pede a troca no próximo
// acesso.
func (s *Service) ResetUserPassword(ctx context.Context, actor *Principal, sourceIP, userID, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := targetUser(ctx, tx, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL,
			must_change_password = 1 WHERE id = ?`, hash, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
		return audit(ctx, tx, now, Entry{ActorUserID: actor.ID, Action: "user.password_reset", TargetType: "user", TargetID: userID,
			SourceIP: sourceIP})
	})
}

// ChangeOwnPassword troca a senha de quem está logado, conferindo a atual.
// Mantém a sessão em uso e derruba as outras.
func (s *Service) ChangeOwnPassword(ctx context.Context, p *Principal, sourceIP, current, next string) error {
	if len(current) > maxPasswordBytes {
		return ErrWrongPassword
	}
	if err := ValidatePassword(next); err != nil {
		return err
	}
	if current == next {
		return ErrSamePassword
	}
	var hash string
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, p.ID).Scan(&hash); err != nil {
		return err
	}
	ok, err := s.verify(ctx, current, hash)
	if err != nil {
		return err
	}
	if !ok {
		return ErrWrongPassword
	}
	newHash, err := s.hash(ctx, next)
	if err != nil {
		return err
	}
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?`, newHash, p.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, p.ID, p.SessionHash); err != nil {
			return err
		}
		return audit(ctx, tx, now, Entry{ActorUserID: p.ID, Action: "user.password_changed", TargetType: "user", TargetID: p.ID,
			SourceIP: sourceIP})
	})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
