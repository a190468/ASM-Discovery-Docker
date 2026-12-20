package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/params"
)

// Parâmetros do servidor: tempo de inatividade da interface web e intervalo
// da varredura automática. Valem para o servidor inteiro. Muda quem tem o
// papel admin (em alguma rede) e o owner, que é admin em todas; qualquer
// usuário lê (a tela usa o tempo de inatividade e mostra o intervalo no
// interruptor "Repetir a cada N min").

// canManageParams: owner ou papel admin em pelo menos uma rede.
func canManageParams(p *authz.Principal) bool {
	if p == nil {
		return false
	}
	if p.IsOwner {
		return true
	}
	for _, r := range p.Roles {
		if r == authz.RoleAdmin {
			return true
		}
	}
	return false
}

type paramsLimits struct {
	MinIdle int `json:"min_idle_minutes"`
	MaxIdle int `json:"max_idle_minutes"`
	MinScan int `json:"min_scan_interval_minutes"`
	MaxScan int `json:"max_scan_interval_minutes"`
}

type paramsResponse struct {
	params.Params
	Defaults  params.Params `json:"defaults"`
	Limits    paramsLimits  `json:"limits"`
	CanManage bool          `json:"can_manage"`
}

func (a *app) paramsGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.Params == nil {
			writeError(w, http.StatusServiceUnavailable, "params_unavailable")
			return
		}
		next(w, r)
	}
}

func (a *app) writeParams(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, paramsResponse{
		Params:   a.o.Params.Get(),
		Defaults: params.Defaults(),
		Limits: paramsLimits{MinIdle: params.MinIdleMinutes, MaxIdle: params.MaxIdleMinutes,
			MinScan: params.MinScanIntervalMinutes, MaxScan: params.MaxScanIntervalMinutes},
		CanManage: canManageParams(principalFrom(r.Context())),
	})
}

// GET /api/params
func (a *app) getParams(w http.ResponseWriter, r *http.Request) { a.writeParams(w, r) }

// PUT /api/params {"idle_minutes":30,"scan_interval_minutes":10}
func (a *app) setParams(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !canManageParams(p) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var req params.Params
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	before := a.o.Params.Get()
	switch err := a.o.Params.Set(r.Context(), req); {
	case errors.Is(err, params.ErrInvalid):
		writeError(w, http.StatusBadRequest, "out_of_range")
		return
	case err != nil:
		a.internal(w, "gravar parâmetros", err)
		return
	}
	a.o.Auth.SetIdle(time.Duration(req.IdleMinutes) * time.Minute)
	if a.o.Control != nil && req.ScanIntervalMinutes != before.ScanIntervalMinutes {
		a.o.Control.SetScanInterval(r.Context(), req.ScanIntervalMinutes*60)
	}
	a.audit(r, authz.Entry{ActorUserID: p.ID, Action: "params.update", TargetType: "server", TargetID: "params",
		Detail: map[string]any{"idle_minutes": req.IdleMinutes, "scan_interval_minutes": req.ScanIntervalMinutes,
			"before": map[string]any{"idle_minutes": before.IdleMinutes, "scan_interval_minutes": before.ScanIntervalMinutes}}})
	a.writeParams(w, r)
}
