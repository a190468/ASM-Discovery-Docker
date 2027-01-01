package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

// SessionCookie é o nome do cookie de sessão.
const SessionCookie = "asm_session"

type ctxKey int

const principalKey ctxKey = 1

func principalFrom(ctx context.Context) *authz.Principal {
	p, _ := ctx.Value(principalKey).(*authz.Principal)
	return p
}

// authed exige sessão válida. Sem ela: 401 {"error":"unauthenticated"}.
func (a *app) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.Auth == nil || a.o.Inventory == nil {
			writeError(w, http.StatusServiceUnavailable, "auth_unavailable")
			return
		}
		c, err := r.Cookie(SessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		p, err := a.o.Auth.Authenticate(r.Context(), c.Value)
		if errors.Is(err, authz.ErrNoSession) {
			a.clearCookie(w, r)
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		if err != nil {
			a.internal(w, "autenticar sessão", err)
			return
		}
		if p.MustChangePassword && !passwordChangeAllowed[r.Method+" "+r.URL.Path] {
			writeError(w, http.StatusForbidden, "password_change_required")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	}
}

// onNetwork confere o papel do usuário na rede {id} para a ação. Rede sem
// papel responde 404 (não revela se ela existe); papel sem a ação, 403.
func (a *app) onNetwork(action authz.Action, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r.Context())
		id := r.PathValue("id")
		if _, ok := p.Roles[id]; !ok {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		if !p.Can(id, action) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

// sameOrigin barra requisições que mudam estado vindas de outro site (CSRF),
// além do SameSite=Strict do cookie: exige JSON (um formulário HTML de outro
// site não consegue mandar application/json sem preflight) e, quando o
// navegador informa, Origin igual ao Host.
func (a *app) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return sameOriginAs("application/json", "json_required", next)
}

// sameOriginFile é o sameOrigin das rotas que recebem um arquivo no corpo:
// application/octet-stream também não sai de um formulário sem preflight.
func (a *app) sameOriginFile(next http.HandlerFunc) http.HandlerFunc {
	return sameOriginAs("application/octet-stream", "file_required", next)
}

func sameOriginAs(contentType, code string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			writeError(w, http.StatusForbidden, "cross_site")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, "cross_site")
				return
			}
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, contentType) {
			writeError(w, http.StatusUnsupportedMediaType, code)
			return
		}
		next(w, r)
	}
}

func (a *app) setupStatus(w http.ResponseWriter, r *http.Request) {
	if a.o.Auth == nil {
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	has, err := a.o.Auth.HasUsers(r.Context())
	if err != nil {
		a.internal(w, "contar usuários", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"needs_admin": !has})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if a.o.Auth == nil || a.o.Inventory == nil {
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	token, p, err := a.o.Auth.Login(r.Context(), strings.TrimSpace(req.Username), req.Password,
		authz.LoginInfo{SourceIP: a.clientIP(r), UserAgent: r.UserAgent()})
	var locked *authz.LockedError
	switch {
	case errors.As(err, &locked):
		w.Header().Set("Retry-After", retryAfter(locked.Until.Sub(a.o.Now())))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "locked", "until": locked.Until.UTC().Format(time.RFC3339)})
		return
	case errors.Is(err, authz.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		a.internal(w, "login", err)
		return
	}
	// Secure depende de como a requisição chegou (secureCookie): em HTTP puro
	// na LAN, um cookie Secure nunca voltaria do navegador.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure decidido em secureCookie
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(authz.SessionAbsolute / time.Second),
		HttpOnly: true,
		Secure:   a.secureCookie(r),
		SameSite: http.SameSiteStrictMode,
	})
	a.writeMe(w, r, p)
}

func retryAfter(d time.Duration) string {
	s := int(d.Seconds()) + 1
	if s < 1 {
		s = 1
	}
	return itoa(s)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.o.Auth.Logout(r.Context(), principalFrom(r.Context()), a.clientIP(r)); err != nil {
		a.internal(w, "logout", err)
		return
	}
	a.clearCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, //nolint:gosec // G124: idem login
		Secure: a.secureCookie(r), SameSite: http.SameSiteStrictMode})
}

func (a *app) secureCookie(r *http.Request) bool {
	switch a.o.CookieSecure {
	case "true":
		return true
	case "false":
		return false
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// clientIP é o IP de origem, para a auditoria e os limites de login. Com
// TrustProxy vale o último IP do X-Forwarded-For, o que o proxy acrescentou:
// os anteriores vieram do próprio cliente e podem ser forjados.
func (a *app) clientIP(r *http.Request) string {
	if a.o.TrustProxy {
		xff := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if ip := net.ParseIP(strings.TrimSpace(xff[len(xff)-1])); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// NetworkRole é uma rede com o papel do usuário nela.
type NetworkRole struct {
	ID   string     `json:"id"`
	Name string     `json:"name"`
	Role authz.Role `json:"role"`
	// Can: ações que o papel permite (a UI esconde o que não pode).
	Can []authz.Action `json:"can"`
}

// MeResponse é o corpo de GET /api/me e de um login bem-sucedido.
type MeResponse struct {
	User     authz.User    `json:"user"`
	Networks []NetworkRole `json:"networks"`
	// LastNetwork: última rede escolhida pelo usuário, se ele ainda a vê.
	LastNetwork string `json:"last_network,omitempty"`
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	a.writeMe(w, r, principalFrom(r.Context()))
}

func (a *app) writeMe(w http.ResponseWriter, r *http.Request, p *authz.Principal) {
	nets, err := a.o.Inventory.Networks(r.Context(), p.NetworkIDs())
	if err != nil {
		a.internal(w, "listar redes", err)
		return
	}
	prefs, err := a.o.Auth.Prefs(r.Context(), p.ID)
	if err != nil {
		a.internal(w, "ler preferências", err)
		return
	}
	resp := MeResponse{User: p.User, Networks: []NetworkRole{}}
	for _, n := range nets {
		role := p.Roles[n.ID]
		nr := NetworkRole{ID: n.ID, Name: n.Name, Role: role, Can: []authz.Action{}}
		for _, act := range []authz.Action{authz.ActionViewNetwork, authz.ActionRunScan, authz.ActionApproveDevices,
			authz.ActionManageNetwork, authz.ActionInternetConsent, authz.ActionGuide, authz.ActionAnalyze, authz.ActionActiveScan, authz.ActionAuthorizeScan} {
			if role.Allows(act) {
				nr.Can = append(nr.Can, act)
			}
		}
		resp.Networks = append(resp.Networks, nr)
		if n.ID == prefs[lastNetworkPref] {
			resp.LastNetwork = n.ID
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) internal(w http.ResponseWriter, what string, err error) {
	if errors.Is(err, context.Canceled) {
		// O navegador desistiu da requisição (página trocada, aba fechada).
		a.o.Logger.Debug("requisição cancelada pelo cliente", "op", what)
		return
	}
	a.o.Logger.Error("erro na API", "op", what, "err", err)
	writeError(w, http.StatusInternalServerError, "internal")
}
