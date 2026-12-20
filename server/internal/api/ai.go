package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

// Ajustes da análise com Claude e Consumo da API (Marco 5, PR 1).
//
// A chave e o liga/desliga valem para o servidor inteiro, então só o owner
// muda. Qualquer usuário vê se a análise está pronta (para as telas avisarem)
// e o Consumo das redes em que tem papel.

func (a *app) aiGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.AI == nil {
			writeError(w, http.StatusServiceUnavailable, "ai_unavailable")
			return
		}
		next(w, r)
	}
}

func (a *app) aiOwner(next http.HandlerFunc) http.HandlerFunc {
	return a.aiGuard(func(w http.ResponseWriter, r *http.Request) {
		if !principalFrom(r.Context()).IsOwner {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	})
}

// aiSettingsResponse é o corpo de GET /api/ai/settings.
type aiSettingsResponse struct {
	ai.Settings
	CanManage  bool       `json:"can_manage"`
	Levels     []ai.Level `json:"levels"`
	ScanModel  string     `json:"scan_model"`
	PricesDate string     `json:"prices_date"`
	Prices     []aiPrice  `json:"prices"`
}

type aiPrice struct {
	Model string `json:"model"`
	ai.Price
}

func (a *app) writeAISettings(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	st, err := a.o.AI.Settings(r.Context(), p.IsOwner)
	if err != nil {
		a.internal(w, "ajustes da IA", err)
		return
	}
	if !p.IsOwner {
		// Quem não administra o servidor não precisa saber de onde vem a chave mestra.
		st.VaultSource, st.VaultError = "", ""
	}
	prices := make([]aiPrice, 0, len(ai.Levels))
	for _, l := range ai.Levels {
		prices = append(prices, aiPrice{Model: l.Model, Price: ai.PriceOf(l.Model)})
	}
	writeJSON(w, http.StatusOK, aiSettingsResponse{Settings: st, CanManage: p.IsOwner, Levels: ai.Levels,
		ScanModel: ai.ScanModel, PricesDate: ai.PricesDate, Prices: prices})
}

// GET /api/ai/settings
func (a *app) aiSettings(w http.ResponseWriter, r *http.Request) { a.writeAISettings(w, r) }

// PUT /api/ai/settings {"enabled":bool}
func (a *app) setAISettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := a.o.AI.SetEnabled(r.Context(), *req.Enabled); err != nil {
		a.internal(w, "ligar a IA", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: principalFrom(r.Context()).ID, Action: "ai.settings", TargetType: "server", TargetID: "ai",
		Detail: map[string]any{"enabled": *req.Enabled}})
	a.writeAISettings(w, r)
}

// PUT /api/ai/key {"key":"sk-ant-..."}: guarda a chave cifrada. A chave nunca
// volta para o navegador nem vai para a auditoria (só a forma mascarada).
func (a *app) setAIKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	switch err := a.o.AI.SetKey(r.Context(), req.Key); {
	case errors.Is(err, ai.ErrBadKey):
		writeError(w, http.StatusBadRequest, "bad_key")
		return
	case errors.Is(err, ai.ErrNoVault):
		writeError(w, http.StatusConflict, "no_vault")
		return
	case err != nil:
		a.internal(w, "guardar a chave da IA", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: principalFrom(r.Context()).ID, Action: "ai.key_set", TargetType: "server", TargetID: "ai",
		Detail: map[string]any{"key": ai.MaskKey(req.Key)}})
	a.writeAISettings(w, r)
}

// DELETE /api/ai/key
func (a *app) deleteAIKey(w http.ResponseWriter, r *http.Request) {
	if err := a.o.AI.DeleteKey(r.Context()); err != nil {
		a.internal(w, "apagar a chave da IA", err)
		return
	}
	a.audit(r, authz.Entry{ActorUserID: principalFrom(r.Context()).ID, Action: "ai.key_delete", TargetType: "server", TargetID: "ai"})
	a.writeAISettings(w, r)
}

// POST /api/ai/key/test: a chave ainda é aceita? Sem custo (GET /v1/models).
// Aberto a quem tem papel em alguma rede, porque a tela Consumo testa ao abrir.
func (a *app) testAIKey(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !p.IsOwner && len(p.Roles) == 0 {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, a.o.AI.TestKey(r.Context()))
}

// GET /api/ai/usage[?network=<id>]: gasto do mês e últimos usos. O owner vê
// tudo; os demais, só as redes em que têm papel.
func (a *app) aiUsage(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	sc := ai.Scope{All: p.IsOwner, Networks: p.NetworkIDs()}
	if net := r.URL.Query().Get("network"); net != "" {
		if !p.IsOwner && !p.Can(net, authz.ActionViewNetwork) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		sc = ai.Scope{Networks: []string{net}}
	}
	u, err := a.o.AI.Usage(r.Context(), sc)
	if err != nil {
		a.internal(w, "consumo da IA", err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}
