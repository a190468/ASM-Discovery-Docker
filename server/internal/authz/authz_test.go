package authz

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

var ctx = context.Background()

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newService(t *testing.T) (*Service, *store.DB, *clock) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "asm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	s, err := New(db, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, db, c
}

func auditCount(t *testing.T, db *store.DB, action string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPasswordHash(t *testing.T) {
	h, err := crypto.HashPassword("correta-cavalo-bateria")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := crypto.VerifyPassword("correta-cavalo-bateria", h); !ok || err != nil {
		t.Fatalf("senha certa recusada: %v %v", ok, err)
	}
	if ok, _ := crypto.VerifyPassword("errada", h); ok {
		t.Fatal("senha errada aceita")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=65536,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=999999999,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"} {
		if _, err := crypto.VerifyPassword("x", bad); !errors.Is(err, crypto.ErrBadHash) {
			t.Fatalf("hash %q: err = %v, quer ErrBadHash", bad, err)
		}
	}
}

func TestFirstAdminLoginAndLogout(t *testing.T) {
	s, db, _ := newService(t)
	if has, _ := s.HasUsers(ctx); has {
		t.Fatal("banco novo não deveria ter usuários")
	}
	if _, err := s.CreateAdmin(ctx, "andre", "curta"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("senha curta: %v", err)
	}
	if _, err := s.CreateAdmin(ctx, "a b", "senha-bem-longa"); !errors.Is(err, ErrBadUsername) {
		t.Fatalf("usuário inválido: %v", err)
	}
	u, err := s.CreateAdmin(ctx, "andre", "senha-bem-longa")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAdmin(ctx, "ANDRE", "outra-senha-longa"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("usuário repetido (sem diferenciar maiúsculas): %v", err)
	}

	token, p, err := s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{SourceIP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != u.ID || !p.IsOwner || p.Roles["net_default"] != RoleAdmin {
		t.Fatalf("principal = %+v", p)
	}
	if !p.Can("net_default", ActionRunScan) || p.Can("net_outra", ActionViewNetwork) {
		t.Fatal("papéis errados")
	}

	// O banco guarda só o hash do token.
	var stored string
	if err := db.QueryRowContext(ctx, `SELECT token_hash FROM sessions`).Scan(&stored); err != nil || stored == token {
		t.Fatalf("token em claro no banco ou sessão ausente: %v", err)
	}

	got, err := s.Authenticate(ctx, token)
	if err != nil || got.ID != u.ID {
		t.Fatalf("Authenticate = %+v, %v", got, err)
	}
	if err := s.Logout(ctx, got, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("sessão continuou válida depois do logout: %v", err)
	}
	for _, a := range []string{"user.created", "role.granted", "auth.login", "auth.logout"} {
		if auditCount(t, db, a) != 1 {
			t.Fatalf("auditoria sem %s", a)
		}
	}
}

func TestLoginFailuresAndLockout(t *testing.T) {
	s, db, c := newService(t)
	if _, err := s.CreateAdmin(ctx, "andre", "senha-bem-longa"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login(ctx, "ninguem", "x", LoginInfo{}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("usuário inexistente: %v", err)
	}
	for i := 0; i < MaxFailures; i++ {
		if _, _, err := s.Login(ctx, "andre", "errada", LoginInfo{}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("falha %d: %v", i+1, err)
		}
	}
	// Bloqueado: nem a senha certa entra.
	var locked *LockedError
	if _, _, err := s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{}); !errors.As(err, &locked) {
		t.Fatalf("depois de %d falhas: %v, quer bloqueio", MaxFailures, err)
	}
	if d := locked.Until.Sub(c.t); d != LockBase {
		t.Fatalf("1º bloqueio = %s, quer %s", d, LockBase)
	}
	// Passado o bloqueio, a senha certa entra e zera o contador.
	c.t = c.t.Add(LockBase + time.Second)
	if _, _, err := s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{}); err != nil {
		t.Fatalf("depois do bloqueio: %v", err)
	}
	var fails int
	if err := db.QueryRowContext(ctx, `SELECT failed_logins FROM users`).Scan(&fails); err != nil || fails != 0 {
		t.Fatalf("failed_logins = %d, %v", fails, err)
	}
	if n := auditCount(t, db, "auth.login_failed"); n != MaxFailures+2 {
		t.Fatalf("auth.login_failed = %d, quer %d", n, MaxFailures+2)
	}
}

func TestSessionExpiresWhenIdleAndOnPasswordReset(t *testing.T) {
	s, _, c := newService(t)
	if _, err := s.CreateAdmin(ctx, "andre", "senha-bem-longa"); err != nil {
		t.Fatal(err)
	}
	token, _, err := s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(SessionIdle + time.Minute)
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("sessão inativa por mais de %s: %v", SessionIdle, err)
	}

	token, _, err = s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(ctx, "andre", "nova-senha-longa"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("troca de senha deveria derrubar as sessões: %v", err)
	}
	if _, _, err := s.Login(ctx, "andre", "nova-senha-longa", LoginInfo{}); err != nil {
		t.Fatal(err)
	}
}

func TestRoles(t *testing.T) {
	cases := []struct {
		role Role
		view bool
		scan bool
	}{
		{RoleAdmin, true, true},
		{RoleTechnician, true, true},
		{RoleViewer, true, false},
		{Role("owner"), false, false},
	}
	for _, c := range cases {
		if c.role.Allows(ActionViewNetwork) != c.view || c.role.Allows(ActionRunScan) != c.scan {
			t.Fatalf("%s: view=%v scan=%v", c.role, c.role.Allows(ActionViewNetwork), c.role.Allows(ActionRunScan))
		}
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	s, db, _ := newService(t)
	if err := s.Audit(ctx, Entry{Action: "teste"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("DELETE em audit_log deveria falhar")
	}
	if _, err := db.ExecContext(ctx, `UPDATE audit_log SET action = 'x'`); err == nil {
		t.Fatal("UPDATE em audit_log deveria falhar")
	}
}

func TestValidatePasswordMinimum(t *testing.T) {
	if MinPasswordLen != 12 {
		t.Fatalf("mínimo = %d, esperado 12", MinPasswordLen)
	}
	if err := ValidatePassword("12345678901"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("11 caracteres: %v", err)
	}
	if err := ValidatePassword("123456789012"); err != nil {
		t.Fatalf("12 caracteres: %v", err)
	}
	// Conta caracteres, não bytes: "ç" vale 1.
	if err := ValidatePassword("çççççççççç1"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("11 caracteres com acento: %v", err)
	}
}

func TestSetIdleAndCheckDoesNotRenew(t *testing.T) {
	s, _, c := newService(t)
	if _, err := s.CreateAdmin(ctx, "andre", "senha-bem-longa"); err != nil {
		t.Fatal(err)
	}
	s.SetIdle(10 * time.Minute)
	token, _, err := s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}
	// Conferências automáticas (Check) a cada 4 min não seguram a sessão.
	for range 2 {
		c.t = c.t.Add(4 * time.Minute)
		if _, err := s.Check(ctx, token); err != nil {
			t.Fatalf("Check dentro do prazo: %v", err)
		}
	}
	c.t = c.t.Add(3 * time.Minute) // 11 min sem uso
	if _, err := s.Check(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check depois de 11 min sem uso: %v", err)
	}

	// Uso de verdade (Authenticate) renova.
	token, _, err = s.Login(ctx, "andre", "senha-bem-longa", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		c.t = c.t.Add(8 * time.Minute)
		if _, err := s.Authenticate(ctx, token); err != nil {
			t.Fatalf("Authenticate dentro do prazo: %v", err)
		}
	}
	if s.SetIdle(0); s.Idle() != SessionIdle {
		t.Fatalf("SetIdle(0) = %s", s.Idle())
	}
}
