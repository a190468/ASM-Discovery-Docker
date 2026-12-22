package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

// Usuários e acesso: a tela do dono do servidor (criar, papel por rede,
// desativar, redefinir senha) e a troca da própria senha.

// passwordChangeAllowed são as rotas que quem precisa trocar a senha ainda
// pode usar; o resto da API responde 403 password_change_required.
var passwordChangeAllowed = map[string]bool{
	"GET /api/me":           true,
	"POST /api/me/password": true,
	"POST /api/auth/logout": true,
	"GET /api/me/prefs":     true,
	"PUT /api/me/prefs":     true,
	"GET /api/about":        true,
}

// ownerOnly exige o dono do servidor (403 forbidden para os outros).
func (a *app) ownerOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !principalFrom(r.Context()).IsOwner {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

// UsersResponse é o corpo de GET /api/users.
type UsersResponse struct {
	Users    []authz.UserInfo    `json:"users"`
	Networks []authz.NetworkName `json:"networks"`
	// MinPassword é o tamanho mínimo de senha, para a tela avisar antes.
	MinPassword int `json:"min_password"`
}

func (a *app) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.o.Auth.ListUsers(r.Context())
	if err != nil {
		a.internal(w, "listar usuários", err)
		return
	}
	nets, err := a.o.Auth.Networks(r.Context())
	if err != nil {
		a.internal(w, "listar redes", err)
		return
	}
	writeJSON(w, http.StatusOK, UsersResponse{Users: users, Networks: nets, MinPassword: authz.MinPasswordLen})
}

type createUserRequest struct {
	Username string                `json:"username"`
	Password string                `json:"password"`
	Roles    map[string]authz.Role `json:"roles"`
}

func (a *app) createUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	u, err := a.o.Auth.CreateUser(r.Context(), principalFrom(r.Context()), a.clientIP(r), strings.TrimSpace(req.Username), req.Password, req.Roles)
	if a.userError(w, "criar usuário", err) {
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

type rolesRequest struct {
	Roles map[string]authz.Role `json:"roles"`
}

func (a *app) setUserRoles(w http.ResponseWriter, r *http.Request) {
	var req rolesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	err := a.o.Auth.SetUserRoles(r.Context(), principalFrom(r.Context()), a.clientIP(r), r.PathValue("uid"), req.Roles)
	if a.userError(w, "mudar papéis", err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) setUserDisabled(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Disabled *bool `json:"disabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Disabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	err := a.o.Auth.SetUserDisabled(r.Context(), principalFrom(r.Context()), a.clientIP(r), r.PathValue("uid"), *req.Disabled)
	if a.userError(w, "desativar usuário", err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	err := a.o.Auth.ResetUserPassword(r.Context(), principalFrom(r.Context()), a.clientIP(r), r.PathValue("uid"), req.Password)
	if a.userError(w, "redefinir senha", err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	p := principalFrom(r.Context())
	if a.userError(w, "trocar senha", a.o.Auth.ChangeOwnPassword(r.Context(), p, a.clientIP(r), req.Current, req.New)) {
		return
	}
	p.MustChangePassword = false
	a.writeMe(w, r, p)
}

// userError traduz os erros da gestão de usuários em códigos da API. Devolve
// true quando já respondeu.
func (a *app) userError(w http.ResponseWriter, what string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, authz.ErrUserNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, authz.ErrUserExists):
		writeError(w, http.StatusConflict, "user_exists")
	case errors.Is(err, authz.ErrOwnerProtected):
		writeError(w, http.StatusConflict, "owner_protected")
	case errors.Is(err, authz.ErrBadUsername):
		writeError(w, http.StatusBadRequest, "bad_username")
	case errors.Is(err, authz.ErrWeakPassword):
		writeError(w, http.StatusBadRequest, "weak_password")
	case errors.Is(err, authz.ErrLongPassword):
		writeError(w, http.StatusBadRequest, "long_password")
	case errors.Is(err, authz.ErrSamePassword):
		writeError(w, http.StatusBadRequest, "same_password")
	case errors.Is(err, authz.ErrWrongPassword):
		writeError(w, http.StatusBadRequest, "wrong_password")
	case errors.Is(err, authz.ErrNoRoles):
		writeError(w, http.StatusBadRequest, "no_roles")
	case errors.Is(err, authz.ErrBadRole), errors.Is(err, authz.ErrUnknownNetwork):
		writeError(w, http.StatusBadRequest, "bad_roles")
	default:
		a.internal(w, what, err)
	}
	return true
}
