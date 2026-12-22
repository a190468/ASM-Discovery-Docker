package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

func TestUsersOwnerFlow(t *testing.T) {
	env := newAPI(t, true)
	owner := env.login("admin", adminPass)

	rec := env.do(http.MethodPost, "/api/users",
		`{"username":"marcos","password":"senha-inicial-1","roles":{"net_default":"technician"}}`, withCookie(owner))
	if rec.Code != http.StatusCreated {
		t.Fatalf("criar: %d %s", rec.Code, rec.Body.String())
	}
	created := decode[authz.UserInfo](t, rec)

	for body, code := range map[string]string{
		`{"username":"marcos","password":"senha-inicial-1","roles":{"net_default":"viewer"}}`:                "user_exists",
		`{"username":"ana","password":"curta","roles":{"net_default":"viewer"}}`:                             "weak_password",
		`{"username":"ana","password":"senha-boa-123","roles":{}}`:                                           "no_roles",
		`{"username":"ana","password":"senha-boa-123","roles":{"net_x":"viewer"}}`:                           "bad_roles",
		`{"username":"a b","password":"senha-boa-123","roles":{"net_default":"viewer"}}`:                     "bad_username",
		`{"username":"ana","password":"` + strings.Repeat("a", 2000) + `","roles":{"net_default":"viewer"}}`: "long_password",
	} {
		rec := env.do(http.MethodPost, "/api/users", body, withCookie(owner))
		if got := decode[map[string]string](t, rec)["error"]; got != code {
			t.Errorf("%s: %d %s, quero %s", body, rec.Code, got, code)
		}
	}

	list := decode[UsersResponse](t, env.do(http.MethodGet, "/api/users", "", withCookie(owner)))
	if len(list.Users) != 2 || len(list.Networks) == 0 || list.MinPassword != authz.MinPasswordLen {
		t.Fatalf("lista: %+v", list)
	}

	// O novo usuário entra, mas só consegue trocar a senha.
	user := env.login("marcos", "senha-inicial-1")
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(user)))
	if !me.User.MustChangePassword {
		t.Fatal("must_change_password deveria vir no /api/me")
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(user)); rec.Code != http.StatusForbidden {
		t.Fatalf("antes de trocar a senha: %d", rec.Code)
	}
	rec = env.do(http.MethodPost, "/api/me/password", `{"current":"senha-inicial-1","new":"senha-nova-123"}`, withCookie(user))
	if rec.Code != http.StatusOK || decode[MeResponse](t, rec).User.MustChangePassword {
		t.Fatalf("trocar senha: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(user)); rec.Code != http.StatusOK {
		t.Fatalf("depois de trocar a senha: %d", rec.Code)
	}
	// Usuário comum não chega na tela do dono.
	if rec := env.do(http.MethodGet, "/api/users", "", withCookie(user)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico listando usuários: %d", rec.Code)
	}

	base := "/api/users/" + created.ID
	if rec := env.do(http.MethodPut, base+"/roles", `{"roles":{"net_default":"viewer"}}`, withCookie(owner)); rec.Code != http.StatusNoContent {
		t.Fatalf("papel: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, base+"/password", `{"password":"outra-senha-9"}`, withCookie(owner)); rec.Code != http.StatusNoContent {
		t.Fatalf("redefinir: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodGet, "/api/me", "", withCookie(user)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sessão depois de redefinir a senha: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, base+"/disabled", `{"disabled":true}`, withCookie(owner)); rec.Code != http.StatusNoContent {
		t.Fatalf("desativar: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, base+"/disabled", `{}`, withCookie(owner)); rec.Code != http.StatusBadRequest {
		t.Fatalf("desativar sem campo: %d", rec.Code)
	}
	ownerID := list.Users[0].ID
	if got := decode[map[string]string](t, env.do(http.MethodPut, "/api/users/"+ownerID+"/disabled", `{"disabled":true}`,
		withCookie(owner)))["error"]; got != "owner_protected" {
		t.Fatalf("desativar o dono: %s", got)
	}
	if rec := env.do(http.MethodPut, "/api/users/usr_x/roles", `{"roles":{"net_default":"viewer"}}`, withCookie(owner)); rec.Code != http.StatusNotFound {
		t.Fatalf("usuário inexistente: %d", rec.Code)
	}
	// CSRF: mudanças exigem JSON.
	rec = env.do(http.MethodPost, "/api/users", "", withCookie(owner))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("sem JSON: %d", rec.Code)
	}
}

func TestChangeOwnPasswordErrors(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	for body, code := range map[string]string{
		`{"current":"errada","new":"senha-nova-123"}`:                               "wrong_password",
		`{"current":"` + adminPass + `","new":"curta"}`:                             "weak_password",
		`{"current":"` + adminPass + `","new":"` + adminPass + `"}`:                 "same_password",
		`{"current":"` + adminPass + `","new":"` + strings.Repeat("a", 2000) + `"}`: "long_password",
	} {
		if got := decode[map[string]string](t, env.do(http.MethodPost, "/api/me/password", body, withCookie(c)))["error"]; got != code {
			t.Errorf("%s: %s, quero %s", body, got, code)
		}
	}
}
