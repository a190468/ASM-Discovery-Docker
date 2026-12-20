package authz

import (
	"errors"
	"testing"
)

func ownerPrincipal(t *testing.T, s *Service) *Principal {
	t.Helper()
	u, err := s.CreateAdmin(ctx, "dono", "senha-do-dono-1")
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := s.Login(ctx, "dono", "senha-do-dono-1", LoginInfo{})
	if err != nil || p.ID != u.ID {
		t.Fatalf("login do dono: %v", err)
	}
	return p
}

func TestCreateUserMustChangePasswordThenChanges(t *testing.T) {
	s, db, _ := newService(t)
	owner := ownerPrincipal(t, s)
	u, err := s.CreateUser(ctx, owner, "10.0.0.5", "marcos", "senha-inicial-1", map[string]Role{"net_default": RoleTechnician})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, owner, "", "MARCOS", "senha-inicial-1", map[string]Role{"net_default": RoleViewer}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("nome repetido (sem diferenciar maiúsculas): %v", err)
	}
	_, p, err := s.Login(ctx, "marcos", "senha-inicial-1", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.MustChangePassword || p.IsOwner || p.Roles["net_default"] != RoleTechnician {
		t.Fatalf("principal do novo usuário: %+v", p)
	}
	if err := s.ChangeOwnPassword(ctx, p, "", "errada", "senha-nova-123"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("senha atual errada: %v", err)
	}
	if err := s.ChangeOwnPassword(ctx, p, "", "senha-inicial-1", "senha-inicial-1"); !errors.Is(err, ErrSamePassword) {
		t.Fatalf("mesma senha: %v", err)
	}
	if err := s.ChangeOwnPassword(ctx, p, "", "senha-inicial-1", "curta"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("senha curta: %v", err)
	}
	if err := s.ChangeOwnPassword(ctx, p, "", "senha-inicial-1", "senha-nova-123"); err != nil {
		t.Fatal(err)
	}
	_, p2, err := s.Login(ctx, "marcos", "senha-nova-123", LoginInfo{})
	if err != nil || p2.MustChangePassword {
		t.Fatalf("depois da troca: %v %+v", err, p2)
	}
	for action, want := range map[string]int{"user.created": 2, "role.granted": 2, "user.password_changed": 1} {
		if n := auditCount(t, db, action); n != want {
			t.Errorf("auditoria %s = %d, quero %d", action, n, want)
		}
	}
	list, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || !list[0].IsOwner || list[1].ID != u.ID || list[1].Roles["net_default"] != RoleTechnician {
		t.Fatalf("lista: %+v", list)
	}
}

func TestCreateUserValidation(t *testing.T) {
	s, _, _ := newService(t)
	owner := ownerPrincipal(t, s)
	cases := []struct {
		name, user, pass string
		roles            map[string]Role
		want             error
	}{
		{"sem papel", "ana", "senha-boa-123", nil, ErrNoRoles},
		{"papel inválido", "ana", "senha-boa-123", map[string]Role{"net_default": "root"}, ErrBadRole},
		{"rede desconhecida", "ana", "senha-boa-123", map[string]Role{"net_x": RoleViewer}, ErrUnknownNetwork},
		{"nome com espaço", "ana maria", "senha-boa-123", map[string]Role{"net_default": RoleViewer}, ErrBadUsername},
		{"senha curta", "ana", "curta", map[string]Role{"net_default": RoleViewer}, ErrWeakPassword},
	}
	for _, c := range cases {
		if _, err := s.CreateUser(ctx, owner, "", c.user, c.pass, c.roles); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, quero %v", c.name, err, c.want)
		}
	}
}

func TestDisableResetAndRolesSkipOwner(t *testing.T) {
	s, db, _ := newService(t)
	owner := ownerPrincipal(t, s)
	u, err := s.CreateUser(ctx, owner, "", "carla", "senha-inicial-1", map[string]Role{"net_default": RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.Login(ctx, "carla", "senha-inicial-1", LoginInfo{})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.SetUserRoles(ctx, owner, "", u.ID, map[string]Role{"net_default": RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(ctx, tok)
	if err != nil || p.Roles["net_default"] != RoleAdmin {
		t.Fatalf("papel novo vale na hora: %v %+v", err, p)
	}
	if err := s.SetUserRoles(ctx, owner, "", u.ID, map[string]Role{}); !errors.Is(err, ErrNoRoles) {
		t.Fatalf("tirar todos os papéis: %v", err)
	}

	if err := s.SetUserDisabled(ctx, owner, "", u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatalf("sessão de usuário desativado continua: %v", err)
	}
	if _, _, err := s.Login(ctx, "carla", "senha-inicial-1", LoginInfo{}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login de desativado: %v", err)
	}
	if err := s.SetUserDisabled(ctx, owner, "", u.ID, false); err != nil {
		t.Fatal(err)
	}

	if err := s.ResetUserPassword(ctx, owner, "", u.ID, "outra-senha-99"); err != nil {
		t.Fatal(err)
	}
	_, p, err = s.Login(ctx, "carla", "outra-senha-99", LoginInfo{})
	if err != nil || !p.MustChangePassword {
		t.Fatalf("depois de redefinir: %v %+v", err, p)
	}

	for _, err := range []error{
		s.SetUserDisabled(ctx, owner, "", owner.ID, true),
		s.ResetUserPassword(ctx, owner, "", owner.ID, "qualquer-senha"),
		s.SetUserRoles(ctx, owner, "", owner.ID, map[string]Role{"net_default": RoleViewer}),
	} {
		if !errors.Is(err, ErrOwnerProtected) {
			t.Errorf("mexer no dono pela tela: %v", err)
		}
	}
	if err := s.SetUserDisabled(ctx, owner, "", "usr_nao_existe", true); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("usuário inexistente: %v", err)
	}
	for action, want := range map[string]int{"user.disabled": 1, "user.enabled": 1, "user.password_reset": 1} {
		if n := auditCount(t, db, action); n != want {
			t.Errorf("auditoria %s = %d, quero %d", action, n, want)
		}
	}
}
