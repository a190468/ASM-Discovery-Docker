package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// PairingConfig é o que a tela "Adicionar agente" precisa para montar o
// arquivo de configuração do agente remoto.
type PairingConfig struct {
	// ServerURL é o endereço wss:// que o agente remoto usa (ASM_AGENT_PUBLIC_URL
	// ou derivado do primeiro ASM_TLS_SANS). Vazio = a tela pede para configurar.
	ServerURL string
	// ServerPin é o pin da chave do listener de agentes ("sha256/<base64>").
	ServerPin string
	// Forget derruba a sessão de um agente removido (hub). nil = só o banco.
	Forget func(agentID string)
}

// PairingInfo é o que GET /api/networks/{id}/agent-tokens devolve.
type PairingInfo struct {
	ServerURL string                   `json:"server_url"`
	ServerPin string                   `json:"server_pin"`
	Tokens    []inventory.PairingToken `json:"tokens"`
}

// IssuedToken é a resposta de POST /api/networks/{id}/agent-tokens: o token
// aparece só aqui, uma vez, já dentro do arquivo .env do agente.
type IssuedToken struct {
	inventory.PairingToken
	Token     string `json:"token"`
	ServerURL string `json:"server_url"`
	ServerPin string `json:"server_pin"`
	EnvFile   string `json:"env_file"`
}

// AgentEnvFile monta o .env que docker-compose.agent.yml lê.
func AgentEnvFile(serverURL, pin, token, networkName, expiresAt string) string {
	var b strings.Builder
	b.WriteString("# Agente remoto do ASM-Discovery")
	if networkName != "" {
		b.WriteString(" para o local \"" + strings.ReplaceAll(networkName, "\n", " ") + "\"")
	}
	b.WriteString("\n# Use com: docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build\n")
	b.WriteString("# O token vale uma vez e vence em " + expiresAt + " (UTC). Depois do pareamento\n")
	b.WriteString("# o agente guarda o próprio certificado e o token não serve para mais nada.\n")
	b.WriteString("ASM_SERVER_URL=" + serverURL + "\n")
	b.WriteString("ASM_SERVER_PIN=" + pin + "\n")
	b.WriteString("ASM_PAIRING_TOKEN=" + token + "\n")
	return b.String()
}

func (a *app) pairingInfo(w http.ResponseWriter, r *http.Request) {
	if a.o.Pairing == nil {
		writeError(w, http.StatusServiceUnavailable, "agents_off")
		return
	}
	list, err := a.o.Inventory.PairingTokens(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "tokens de pareamento", err)
		return
	}
	writeJSON(w, http.StatusOK, PairingInfo{ServerURL: a.o.Pairing.ServerURL, ServerPin: a.o.Pairing.ServerPin, Tokens: list})
}

// issuePairingToken: POST /api/networks/{id}/agent-tokens {"label": "...", "ttl_hours": 24}.
func (a *app) issuePairingToken(w http.ResponseWriter, r *http.Request) {
	if a.o.Pairing == nil {
		writeError(w, http.StatusServiceUnavailable, "agents_off")
		return
	}
	if a.o.Pairing.ServerURL == "" {
		writeError(w, http.StatusConflict, "no_server_url")
		return
	}
	var body struct {
		Label    string `json:"label"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	label := strings.TrimSpace(body.Label)
	if utf8.RuneCountInString(label) > 64 {
		writeError(w, http.StatusBadRequest, "bad_label")
		return
	}
	if body.TTLHours < 0 || time.Duration(body.TTLHours)*time.Hour > inventory.MaxPairingTTL {
		writeError(w, http.StatusBadRequest, "bad_ttl")
		return
	}
	p := principalFrom(r.Context())
	net := r.PathValue("id")
	tok, pt, err := a.o.Inventory.IssuePairingToken(r.Context(), net, p.ID, label, time.Duration(body.TTLHours)*time.Hour)
	if err != nil {
		a.internal(w, "emitir token de pareamento", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "agent.token_issued",
		TargetType: "pairing_token", TargetID: pt.ID, SourceIP: a.clientIP(r),
		Detail: map[string]any{"label": label, "expires_at": pt.ExpiresAt}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	name, _ := a.o.Inventory.NetworkName(r.Context(), net)
	writeJSON(w, http.StatusCreated, IssuedToken{
		PairingToken: pt, Token: tok, ServerURL: a.o.Pairing.ServerURL, ServerPin: a.o.Pairing.ServerPin,
		EnvFile: AgentEnvFile(a.o.Pairing.ServerURL, a.o.Pairing.ServerPin, tok, name, pt.ExpiresAt),
	})
}

// cancelPairingToken: DELETE /api/networks/{id}/agent-tokens/{tid}.
func (a *app) cancelPairingToken(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	net, tid := r.PathValue("id"), r.PathValue("tid")
	err := a.o.Inventory.CancelPairingToken(r.Context(), net, tid)
	if errors.Is(err, inventory.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "cancelar token", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "agent.token_cancelled",
		TargetType: "pairing_token", TargetID: tid, SourceIP: a.clientIP(r)}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": tid})
}

// revokeAgent: POST /api/networks/{id}/agents/{aid}/revoke.
func (a *app) revokeAgent(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	net, aid := r.PathValue("id"), r.PathValue("aid")
	err := a.o.Inventory.RevokeAgent(r.Context(), net, aid)
	if errors.Is(err, inventory.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "remover agente", err)
		return
	}
	if a.o.Pairing != nil && a.o.Pairing.Forget != nil {
		a.o.Pairing.Forget(aid)
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "agent.revoked",
		TargetType: "agent", TargetID: aid, SourceIP: a.clientIP(r)}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": aid})
}
