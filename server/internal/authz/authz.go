// Package authz é o login local, as sessões da interface web, o RBAC por rede
// e a auditoria do asm-server (ARCHITECTURE.md §3.1 e §6.3).
//
//   - Senhas com Argon2id (pacote crypto). Bloqueio progressivo depois de
//     MaxFailures falhas seguidas do mesmo IP, e limites por IP e por conta.
//   - Sessão = token aleatório num cookie HttpOnly; o banco guarda só o
//     SHA-256 dele. Logout e desativação valem na hora (sem JWT para revogar).
//   - Papel por rede em role_bindings (admin, technician, viewer). O papel
//     global owner administra usuários e o servidor, mas não vê dados de uma
//     rede sem um papel nela.
//   - Ações sensíveis geram linha em audit_log (append-only no banco).
package authz

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Role é o papel de um usuário numa rede.
type Role string

// Papéis por rede (ARCHITECTURE.md §5, ROLE_BINDINGS).
const (
	RoleAdmin      Role = "admin"
	RoleTechnician Role = "technician"
	RoleViewer     Role = "viewer"
)

// Valid diz se r é um papel conhecido.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleTechnician || r == RoleViewer }

// Action é o que se quer fazer numa rede.
type Action string

// Ações do Marco 1. As demais (aprovar aparelho, Scan Ativo, política...)
// entram com as telas que as usam.
const (
	ActionViewNetwork Action = "network.view" // aparelhos, resumo, histórico, agentes
	ActionRunScan     Action = "scan.run"     // "Varrer agora"
	// ActionApproveDevices: aprovar a lista, autorizar, "não reconheço",
	// retirar e mesclar aparelhos (Aparelhos autorizados). Só admin da rede
	// (ARCHITECTURE.md §5, ROLE_BINDINGS).
	ActionApproveDevices Action = "devices.approve"
	// ActionManageNetwork: renomear a rede. Só admin da rede.
	ActionManageNetwork Action = "network.manage"
	// ActionInternetConsent: autorizar ou negar o envio do IP público da rede
	// ao Shodan InternetDB (Centro de Riscos). Só admin da rede.
	ActionInternetConsent Action = "internet.consent"
	// ActionGuide: pular e retomar etapas, marcar "senhas de fábrica
	// trocadas" e concluir a verificação no Guia do técnico (Marco 4).
	// Admin e técnico da rede; quem só lê vê o Guia sem alterar.
	ActionGuide Action = "guide.run"
	// ActionAnalyze: Analisar aparelho com Claude (manda à Anthropic o texto
	// revisado). Admin e técnico da rede (Marco 5).
	ActionAnalyze Action = "ai.analyze"
	// ActionActiveScan: Scan ativo com Claude (o agente conecta no aparelho).
	// Admin e técnico da rede (Marco 5).
	ActionActiveScan Action = "active_scan.run"
	// ActionAuthorizeScan: declarar quem autorizou varrer uma rede nova, ou
	// retirar a autorização. Admin e técnico: é quem está no local.
	ActionAuthorizeScan Action = "scan.authorize"
)

// Allows diz se o papel permite a ação.
func (r Role) Allows(a Action) bool {
	switch a {
	case ActionViewNetwork:
		return r.Valid()
	case ActionRunScan, ActionGuide, ActionAnalyze, ActionActiveScan, ActionAuthorizeScan:
		return r == RoleAdmin || r == RoleTechnician
	case ActionApproveDevices, ActionManageNetwork, ActionInternetConsent:
		return r == RoleAdmin
	}
	return false
}

// Limites de sessão e de login.
const (
	// SessionIdle é o tempo de inatividade padrão; o servidor troca pelo
	// parâmetro "Tempo de inatividade" com SetIdle.
	SessionIdle     = 12 * time.Hour
	SessionAbsolute = 7 * 24 * time.Hour
	// MaxFailures falhas seguidas do mesmo IP na mesma conta bloqueiam o login
	// dali por LockBase, dobrando a cada nova falha até LockMax. Os limites por
	// IP e por conta estão em loginlimit.go.
	MaxFailures = 5
	LockBase    = time.Minute
	LockMax     = 15 * time.Minute
	// MinPasswordLen é o tamanho mínimo de senha (em caracteres). Vale ao
	// definir uma senha; quem já tinha uma mais curta continua entrando.
	MinPasswordLen = 12
	// maxPasswordBytes limita o custo de hashing de entradas enormes.
	maxPasswordBytes = 1024
	// maxParallelHashes limita quantos Argon2id (64 MiB cada) rodam juntos.
	maxParallelHashes = 2
)

// Erros.
var (
	ErrInvalidCredentials = errors.New("usuário ou senha incorretos")
	ErrUserExists         = errors.New("usuário já existe")
	ErrNoSession          = errors.New("sessão ausente ou expirada")
	ErrLongPassword       = errors.New("senha longa demais")
	ErrWeakPassword       = fmt.Errorf("a senha precisa ter pelo menos %d caracteres", MinPasswordLen)
	ErrBadUsername        = errors.New("nome de usuário inválido (use 3 a 64 letras, números, ponto, hífen, @ ou _)")
)

// LockedError indica login bloqueado pelo excesso de falhas.
type LockedError struct{ Until time.Time }

func (e *LockedError) Error() string {
	return "login bloqueado até " + e.Until.UTC().Format(time.RFC3339)
}

// User é um usuário local.
type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	IsOwner  bool   `json:"is_owner"`
	// MustChangePassword: o dono criou a conta ou redefiniu a senha; até a
	// pessoa trocar, a API só atende /api/me, a troca de senha e o logout.
	MustChangePassword bool `json:"must_change_password"`
}

// Principal é o usuário autenticado de uma requisição, com seus papéis.
type Principal struct {
	User
	// Roles: papel em cada rede (network_id → papel).
	Roles map[string]Role
	// SessionHash identifica a sessão (para o logout).
	SessionHash string
}

// Can diz se o usuário pode fazer a ação na rede.
func (p *Principal) Can(networkID string, a Action) bool {
	if p == nil {
		return false
	}
	r, ok := p.Roles[networkID]
	return ok && r.Allows(a)
}

// NetworkIDs são as redes em que o usuário tem algum papel.
func (p *Principal) NetworkIDs() []string {
	out := make([]string, 0, len(p.Roles))
	for id := range p.Roles {
		out = append(out, id)
	}
	return out
}

// Service implementa login, sessões, usuários e auditoria sobre o banco.
type Service struct {
	db   *store.DB
	now  func() time.Time
	sem  chan struct{}
	fake string       // hash de referência para igualar o tempo com usuário inexistente
	idle atomic.Int64 // inatividade máxima da sessão (time.Duration)

	limiter *loginLimiter
}

// New cria o serviço. now nil = time.Now.
func New(db *store.DB, now func() time.Time) (*Service, error) {
	if now == nil {
		now = time.Now
	}
	fake, err := crypto.HashPassword("senha-de-referencia-para-tempo-constante")
	if err != nil {
		return nil, err
	}
	s := &Service{db: db, now: now, sem: make(chan struct{}, maxParallelHashes), fake: fake, limiter: newLoginLimiter()}
	s.idle.Store(int64(SessionIdle))
	return s, nil
}

// SetIdle troca o tempo de inatividade das sessões (parâmetro "Tempo de
// inatividade"). Vale na hora, inclusive para as sessões abertas. d <= 0 volta
// ao padrão SessionIdle.
func (s *Service) SetIdle(d time.Duration) {
	if d <= 0 {
		d = SessionIdle
	}
	s.idle.Store(int64(d))
}

// Idle devolve o tempo de inatividade em vigor.
func (s *Service) Idle() time.Duration { return time.Duration(s.idle.Load()) }

func (s *Service) nowStr() string { return store.FormatTime(s.now()) }

// verify roda o Argon2id com no máximo maxParallelHashes ao mesmo tempo.
func (s *Service) verify(ctx context.Context, password, hash string) (bool, error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-s.sem }()
	return crypto.VerifyPassword(password, hash)
}

func (s *Service) hash(ctx context.Context, password string) (string, error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.sem }()
	return crypto.HashPassword(password)
}

// ValidateUsername confere o formato do nome de usuário.
func ValidateUsername(u string) error {
	if len(u) < 3 || len(u) > 64 {
		return ErrBadUsername
	}
	for _, c := range u {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '-' || c == '_' || c == '@'
		if !ok {
			return ErrBadUsername
		}
	}
	return nil
}

// ValidatePassword confere o tamanho da senha.
func ValidatePassword(p string) error {
	if utf8.RuneCountInString(p) < MinPasswordLen {
		return ErrWeakPassword
	}
	if len(p) > maxPasswordBytes {
		return ErrLongPassword
	}
	return nil
}

// HasUsers diz se já existe algum usuário (primeiro acesso = nenhum).
func (s *Service) HasUsers(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n > 0, err
}

// CreateAdmin cria um usuário owner com papel admin em todas as redes
// existentes. É o primeiro acesso (`asm-server admin create`): fica na
// auditoria com actor vazio e origem "cli".
func (s *Service) CreateAdmin(ctx context.Context, username, password string) (*User, error) {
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
	u := &User{ID: proto.NewID("usr"), Username: username, IsOwner: true}
	now := s.nowStr()
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ?`, username).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return ErrUserExists
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, is_owner, created_at) VALUES (?, ?, ?, 1, ?)`,
			u.ID, username, hash, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
			SELECT ?, id, 'admin', ? FROM networks WHERE archived = 0`, u.ID, now); err != nil {
			return err
		}
		if err := audit(ctx, tx, now, Entry{Action: "user.created", TargetType: "user", TargetID: u.ID, SourceIP: "cli",
			Detail: map[string]any{"username": username, "is_owner": true}}); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT network_id FROM role_bindings WHERE user_id = ?`, u.ID)
		if err != nil {
			return err
		}
		var nets []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				_ = rows.Close()
				return err
			}
			nets = append(nets, n)
		}
		_ = rows.Close()
		for _, n := range nets {
			if err := audit(ctx, tx, now, Entry{NetworkID: n, Action: "role.granted", TargetType: "user", TargetID: u.ID,
				SourceIP: "cli", Detail: map[string]any{"role": RoleAdmin}}); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// SetPassword troca a senha de um usuário (recuperação pela linha de comando)
// e derruba as sessões dele.
func (s *Service) SetPassword(ctx context.Context, username, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, username).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("usuário %q não existe", username)
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL,
			must_change_password = 0 WHERE id = ?`, hash, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
			return err
		}
		return audit(ctx, tx, now, Entry{Action: "user.password_reset", TargetType: "user", TargetID: id, SourceIP: "cli"})
	})
}

// LoginInfo é a origem do login (vai para a sessão e a auditoria).
type LoginInfo struct {
	SourceIP  string
	UserAgent string
}

// Login confere usuário e senha e abre uma sessão. Devolve o token para o
// cookie. Erros: ErrInvalidCredentials ou *LockedError.
func (s *Service) Login(ctx context.Context, username, password string, li LoginInfo) (string, *Principal, error) {
	if len(password) > maxPasswordBytes || len(username) > 128 {
		return "", nil, ErrInvalidCredentials
	}
	var (
		id, hash        string
		owner, disabled bool
		locked          sql.NullString
	)
	now, ip := s.now(), ipKey(li.SourceIP)
	err := s.db.QueryRowContext(ctx, `SELECT id, password_hash, is_owner, disabled, locked_until FROM users WHERE username = ?`,
		username).Scan(&id, &hash, &owner, &disabled, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		// Mesmos limites e mesmo custo de um usuário existente, para não
		// revelar quem existe.
		if _, until, report := s.limiter.begin(now, "?"+strings.ToLower(username), ip, "", false); !until.IsZero() {
			return "", nil, s.lockedLogin(ctx, "", username, until, report, li)
		}
		_, _ = s.verify(ctx, password, s.fake)
		s.auditLoginFailure(ctx, "", username, "unknown_user", li)
		return "", nil, ErrInvalidCredentials
	}
	if err != nil {
		return "", nil, err
	}
	known, err := s.knownIP(ctx, id, li.SourceIP)
	if err != nil {
		return "", nil, err
	}
	if until := lockedUntil(locked, now); !until.IsZero() && !known {
		return "", nil, s.lockedLogin(ctx, id, username, until, s.limiter.reportAccount(now, id, until), li)
	}
	at, until, report := s.limiter.begin(now, id, ip, hash, known)
	if !until.IsZero() {
		return "", nil, s.lockedLogin(ctx, id, username, until, report, li)
	}
	// A falha é contada antes de conferir a senha, como no limiter: tentativas
	// simultâneas não podem ler todas o mesmo contador.
	if until, err = s.countAccountAttempt(ctx, id, now, known); err != nil {
		return "", nil, err
	}
	if !until.IsZero() {
		return "", nil, s.lockedLogin(ctx, id, username, until, s.limiter.reportAccount(now, id, until), li)
	}
	ok, err := s.verify(ctx, password, hash)
	if err != nil && !errors.Is(err, crypto.ErrBadHash) {
		return "", nil, err
	}
	if !ok || disabled {
		reason := "bad_password"
		if ok && disabled {
			reason = "disabled"
		}
		s.auditLoginFailure(ctx, id, username, reason, li)
		return "", nil, ErrInvalidCredentials
	}

	token, tokenHash, err := newToken()
	if err != nil {
		return "", nil, err
	}
	nowStr := store.FormatTime(now)
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?`, nowStr, id); err != nil {
			return err
		}
		// Sessões vencidas de todo mundo saem aqui, sem job separado.
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ? OR last_seen_at < ?`,
			nowStr, store.FormatTime(now.Add(-s.Idle()))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at, source_ip, user_agent)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, tokenHash, id, nowStr, store.FormatTime(now.Add(SessionAbsolute)), nowStr,
			nullStr(li.SourceIP), nullStr(truncate(li.UserAgent, 256))); err != nil {
			return err
		}
		return audit(ctx, tx, nowStr, Entry{ActorUserID: id, Action: "auth.login", TargetType: "user", TargetID: id, SourceIP: li.SourceIP})
	})
	if err != nil {
		return "", nil, err
	}
	s.limiter.succeed(now, at, id, li.SourceIP)
	p, err := s.principal(ctx, id, tokenHash)
	if err != nil {
		return "", nil, err
	}
	return token, p, nil
}

func lockedUntil(v sql.NullString, now time.Time) time.Time {
	if v.Valid {
		if until, err := store.ParseTime(v.String); err == nil && now.Before(until) {
			return until
		}
	}
	return time.Time{}
}

// countAccountAttempt soma uma falha à conta (o login com sucesso zera) e, ao
// passar de AccountMaxFailures, bloqueia a conta para IPs desconhecidos.
// Devolve o bloqueio se ele começou depois da leitura feita em Login.
func (s *Service) countAccountAttempt(ctx context.Context, id string, now time.Time, known bool) (until time.Time, err error) {
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var failures int
		var locked sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT failed_logins, locked_until FROM users WHERE id = ?`, id).Scan(&failures, &locked); err != nil {
			return err
		}
		if until = lockedUntil(locked, now); !until.IsZero() && !known {
			return nil
		}
		until = time.Time{}
		failures++
		var lock any
		if d := lockFor(failures, AccountMaxFailures); d > 0 {
			lock = store.FormatTime(now.Add(d))
		}
		_, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?`, failures, lock, id)
		return err
	})
	return until, err
}

// lockedLogin devolve o LockedError e audita só a primeira recusa de cada
// bloqueio, para a insistência não encher a auditoria.
func (s *Service) lockedLogin(ctx context.Context, userID, username string, until time.Time, report bool, li LoginInfo) error {
	if report {
		s.auditLoginFailure(ctx, userID, username, "locked", li)
	}
	return &LockedError{Until: until}
}

func (s *Service) auditLoginFailure(ctx context.Context, userID, username, reason string, li LoginInfo) {
	_ = s.Audit(ctx, Entry{ActorUserID: userID, Action: "auth.login_failed", TargetType: "user", TargetID: userID,
		SourceIP: li.SourceIP, Detail: map[string]any{"username": truncate(username, 64), "reason": reason}})
}

// Authenticate valida o token do cookie e devolve o usuário com seus papéis.
// Renova last_seen_at (expiração por inatividade).
func (s *Service) Authenticate(ctx context.Context, token string) (*Principal, error) {
	return s.authenticate(ctx, token, true)
}

// Check valida o token como Authenticate, mas sem renovar last_seen_at: serve
// para conferências automáticas (o ping do WebSocket de UI), que não são uso
// da interface e não podem segurar a sessão aberta.
func (s *Service) Check(ctx context.Context, token string) (*Principal, error) {
	return s.authenticate(ctx, token, false)
}

func (s *Service) authenticate(ctx context.Context, token string, renew bool) (*Principal, error) {
	if token == "" || len(token) > 128 {
		return nil, ErrNoSession
	}
	h := hashToken(token)
	now := s.now()
	var userID, expires, seen string
	var disabled bool
	err := s.db.QueryRowContext(ctx, `SELECT s.user_id, s.expires_at, s.last_seen_at, u.disabled
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`, h).Scan(&userID, &expires, &seen, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	exp, _ := store.ParseTime(expires)
	last, _ := store.ParseTime(seen)
	if disabled || !now.Before(exp) || now.Sub(last) > s.Idle() {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, h)
		return nil, ErrNoSession
	}
	// Grava last_seen_at no máximo uma vez por minuto, para não escrever no
	// banco a cada requisição.
	if renew && now.Sub(last) > time.Minute {
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?`, store.FormatTime(now), h); err != nil {
			return nil, err
		}
	}
	return s.principal(ctx, userID, h)
}

func (s *Service) principal(ctx context.Context, userID, sessionHash string) (*Principal, error) {
	p := &Principal{Roles: map[string]Role{}, SessionHash: sessionHash}
	if err := s.db.QueryRowContext(ctx, `SELECT id, username, is_owner, must_change_password FROM users WHERE id = ?`, userID).
		Scan(&p.ID, &p.Username, &p.IsOwner, &p.MustChangePassword); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT b.network_id, b.role FROM role_bindings b
		JOIN networks n ON n.id = b.network_id WHERE b.user_id = ? AND n.archived = 0`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n, r string
		if err := rows.Scan(&n, &r); err != nil {
			return nil, err
		}
		p.Roles[n] = Role(r)
	}
	return p, rows.Err()
}

// Logout encerra a sessão.
func (s *Service) Logout(ctx context.Context, p *Principal, sourceIP string) error {
	now := s.nowStr()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, p.SessionHash); err != nil {
			return err
		}
		return audit(ctx, tx, now, Entry{ActorUserID: p.ID, Action: "auth.logout", TargetType: "user", TargetID: p.ID, SourceIP: sourceIP})
	})
}

// Entry é uma linha de auditoria.
type Entry struct {
	ActorUserID string
	NetworkID   string
	Action      string
	TargetType  string
	TargetID    string
	SourceIP    string
	Detail      map[string]any
}

// Audit grava uma linha em audit_log.
func (s *Service) Audit(ctx context.Context, e Entry) error {
	return audit(ctx, s.db, s.nowStr(), e)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func audit(ctx context.Context, x execer, now string, e Entry) error {
	var detail any
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return err
		}
		detail = string(b)
	}
	_, err := x.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor_user_id, network_id, action, target_type, target_id, source_ip, detail_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, now, nullStr(e.ActorUserID), nullStr(e.NetworkID), e.Action,
		nullStr(e.TargetType), nullStr(e.TargetID), nullStr(e.SourceIP), detail)
	return err
}

func newToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return strings.TrimSpace(s)
}

// Prefs devolve as preferências do usuário (chave → valor).
func (s *Service) Prefs(ctx context.Context, userID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM user_prefs WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetPref grava uma preferência do usuário; valor vazio apaga a chave.
func (s *Service) SetPref(ctx context.Context, userID, key, value string) error {
	if value == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM user_prefs WHERE user_id = ? AND key = ?`, userID, key)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_prefs(user_id, key, value, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		userID, key, value, s.nowStr())
	return err
}
