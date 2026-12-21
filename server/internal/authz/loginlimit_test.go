package authz

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

const (
	ownerPass = "senha-correta-1234"
	badPass   = "errada-errada"
)

func newOwner(t *testing.T) (*Service, *clock, func(user, pass, ip string) error) {
	t.Helper()
	s, _, c := newService(t)
	if _, err := s.CreateAdmin(ctx, "dono", ownerPass); err != nil {
		t.Fatal(err)
	}
	return s, c, func(user, pass, ip string) error {
		_, _, err := s.Login(ctx, user, pass, LoginInfo{SourceIP: ip})
		return err
	}
}

func isLocked(err error) bool {
	var l *LockedError
	return errors.As(err, &l)
}

// Tentativas simultâneas não podem ler todas o mesmo contador: só MaxFailures
// senhas são conferidas, por mais que cheguem juntas.
func TestLoginParallelFailuresAreAllCounted(t *testing.T) {
	_, _, login := newOwner(t)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		checked int
	)
	for range 60 {
		wg.Go(func() {
			err := login("dono", badPass, "203.0.113.9")
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, ErrInvalidCredentials) {
				checked++
			}
		})
	}
	wg.Wait()
	if checked != MaxFailures {
		t.Fatalf("senhas conferidas = %d, quer %d", checked, MaxFailures)
	}
}

// Quem erra a senha de fora não tranca a conta para os outros endereços.
func TestLoginLockIsPerSourceIP(t *testing.T) {
	_, _, login := newOwner(t)
	for range MaxFailures {
		_ = login("dono", badPass, "203.0.113.9")
	}
	if err := login("dono", ownerPass, "203.0.113.9"); !isLocked(err) {
		t.Fatalf("mesmo IP: %v, quer bloqueio", err)
	}
	if err := login("dono", ownerPass, "192.168.0.5"); err != nil {
		t.Fatalf("outro IP com a senha certa: %v", err)
	}
	// O login do dono não abre o bloqueio do atacante.
	if err := login("dono", badPass, "203.0.113.9"); !isLocked(err) {
		t.Fatalf("atacante depois do login do dono: %v, quer bloqueio", err)
	}
}

// Um IP não testa muitos nomes: depois de IPMaxFailures falhas ele espera a
// janela acabar. Quem já entrou por aquele IP (escritório atrás de NAT) entra.
func TestLoginLimitPerIPAcrossUsernames(t *testing.T) {
	_, c, login := newOwner(t)
	const ip = "203.0.113.9"
	if err := login("dono", ownerPass, ip); err != nil {
		t.Fatal(err)
	}
	for i := range IPMaxFailures {
		if err := login(fmt.Sprintf("nome%d", i), badPass, ip); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("falha %d: %v", i+1, err)
		}
	}
	if err := login("outro-nome", badPass, ip); !isLocked(err) {
		t.Fatalf("depois de %d falhas do IP: %v, quer bloqueio", IPMaxFailures, err)
	}
	if err := login("dono", ownerPass, ip); err != nil {
		t.Fatalf("usuário que já entrou por este IP: %v", err)
	}
	if err := login("outro-nome", badPass, "203.0.113.10"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("outro IP: %v", err)
	}
	c.t = c.t.Add(IPWindow + time.Second)
	if err := login("outro-nome", badPass, ip); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("depois da janela: %v", err)
	}
}

// Ataque de muitos IPs contra uma conta: IP novo é bloqueado, mas o dono entra
// pelo endereço que já usou.
func TestLoginDistributedAttack(t *testing.T) {
	_, _, login := newOwner(t)
	if err := login("dono", ownerPass, "192.168.0.5"); err != nil {
		t.Fatal(err)
	}
	for i := range AccountMaxFailures {
		if err := login("dono", badPass, fmt.Sprintf("203.0.113.%d", i)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("falha %d: %v", i+1, err)
		}
	}
	if err := login("dono", badPass, "198.51.100.1"); !isLocked(err) {
		t.Fatalf("IP novo: %v, quer bloqueio", err)
	}
	if err := login("dono", ownerPass, "192.168.0.5"); err != nil {
		t.Fatalf("IP conhecido: %v", err)
	}
}

// O IP conhecido vem da auditoria, então continua valendo depois de reiniciar.
func TestLoginKnownIPSurvivesRestart(t *testing.T) {
	s, db, c := newService(t)
	if _, err := s.CreateAdmin(ctx, "dono", ownerPass); err != nil {
		t.Fatal(err)
	}
	li := LoginInfo{SourceIP: "192.168.0.5"}
	if _, _, err := s.Login(ctx, "dono", ownerPass, li); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET failed_logins = 60, locked_until = '2027-01-01T00:00:00.000Z'`); err != nil {
		t.Fatal(err)
	}
	s2, err := New(db, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Login(ctx, "dono", ownerPass, LoginInfo{SourceIP: "198.51.100.1"}); !isLocked(err) {
		t.Fatalf("IP novo: %v, quer bloqueio", err)
	}
	if _, _, err := s2.Login(ctx, "dono", ownerPass, li); err != nil {
		t.Fatalf("IP conhecido depois de reiniciar: %v", err)
	}
}

// Nome que não existe bloqueia igual ao que existe: a resposta não revela quem
// tem conta.
func TestLoginUnknownUserLocksTheSame(t *testing.T) {
	_, _, login := newOwner(t)
	for _, u := range []string{"dono", "naoexiste"} {
		for i := range MaxFailures {
			if err := login(u, badPass, "203.0.113.9"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("%s, falha %d: %v", u, i+1, err)
			}
		}
		if err := login(u, badPass, "203.0.113.9"); !isLocked(err) {
			t.Fatalf("%s depois de %d falhas: %v, quer bloqueio", u, MaxFailures, err)
		}
	}
}

// Redefinir a senha (tela ou linha de comando, que é outro processo) libera.
func TestLoginPasswordResetClearsLock(t *testing.T) {
	s, _, login := newOwner(t)
	for range MaxFailures {
		_ = login("dono", badPass, "192.168.0.5")
	}
	if err := s.SetPassword(ctx, "dono", "senha-nova-567890"); err != nil {
		t.Fatal(err)
	}
	if err := login("dono", "senha-nova-567890", "192.168.0.5"); err != nil {
		t.Fatalf("depois de redefinir a senha: %v", err)
	}
}

// Insistir durante o bloqueio não enche a auditoria: uma linha por bloqueio.
func TestLoginLockedAttemptsAuditedOnce(t *testing.T) {
	s, _, login := newOwner(t)
	for range MaxFailures + 20 {
		_ = login("dono", badPass, "203.0.113.9")
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login_failed'
		AND json_extract(detail_json, '$.reason') = 'locked'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("linhas de bloqueio = %d (%v), quer 1", n, err)
	}
}

func TestIPKeyGroupsIPv6Network(t *testing.T) {
	if ipKey("2001:db8:1:2::1") != ipKey("2001:db8:1:2:ffff::9") || ipKey("2001:db8:1:2::1") == ipKey("2001:db8:1:3::1") {
		t.Fatal("IPv6 deve contar por /64")
	}
	if ipKey("203.0.113.9") == ipKey("203.0.113.10") {
		t.Fatal("IPv4 deve contar por endereço")
	}
}
