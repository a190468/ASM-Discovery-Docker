package inventory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Prazo dos tokens de pareamento emitidos pela interface ("Adicionar agente").
const (
	DefaultPairingTTL = 24 * time.Hour
	MaxPairingTTL     = 7 * 24 * time.Hour
)

// PairingToken é um token de pareamento pendente (o valor em si só aparece
// uma vez, na resposta de IssuePairingToken).
type PairingToken struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	Label     string `json:"label,omitempty"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

func pairingHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// IssuePairingToken cria um token de uso único para um agente entrar na rede.
// ttl fora de (0, MaxPairingTTL] vira DefaultPairingTTL.
func (e *Engine) IssuePairingToken(ctx context.Context, networkID, userID, label string, ttl time.Duration) (string, PairingToken, error) {
	if ttl <= 0 || ttl > MaxPairingTTL {
		ttl = DefaultPairingTTL
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", PairingToken{}, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	now := e.now().UTC()
	pt := PairingToken{
		ID: proto.NewID("ptk"), NetworkID: networkID, Label: strings.TrimSpace(label), CreatedBy: userID,
		CreatedAt: store.FormatTime(now), ExpiresAt: store.FormatTime(now.Add(ttl)),
	}
	_, err := e.db.ExecContext(ctx, `INSERT INTO pairing_tokens (id, token_hash, network_id, label, created_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, pt.ID, pairingHash(tok), networkID, nullStr(pt.Label), nullStr(userID), pt.CreatedAt, pt.ExpiresAt)
	if err != nil {
		return "", PairingToken{}, err
	}
	return tok, pt, nil
}

// PairingTokens lista os tokens da rede ainda utilizáveis (sem uso, sem
// cancelamento e dentro do prazo), do mais novo para o mais antigo.
func (e *Engine) PairingTokens(ctx context.Context, networkID string) ([]PairingToken, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, network_id, COALESCE(label,''), COALESCE(created_by,''), created_at, expires_at
		FROM pairing_tokens WHERE network_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		ORDER BY created_at DESC`, networkID, e.nowStr())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []PairingToken{}
	for rows.Next() {
		var p PairingToken
		if err := rows.Scan(&p.ID, &p.NetworkID, &p.Label, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CancelPairingToken invalida um token pendente da rede. ErrNotFound se ele
// não existe, é de outra rede ou já foi usado/cancelado.
func (e *Engine) CancelPairingToken(ctx context.Context, networkID, id string) error {
	res, err := e.db.ExecContext(ctx, `UPDATE pairing_tokens SET revoked_at = ?
		WHERE id = ? AND network_id = ? AND used_at IS NULL AND revoked_at IS NULL`, e.nowStr(), id, networkID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RedeemPairingToken consome o token numa única operação e devolve a rede de
// destino. ok=false: token desconhecido, já usado, cancelado ou vencido.
func (e *Engine) RedeemPairingToken(ctx context.Context, tok, agentID string) (string, bool, error) {
	if tok == "" {
		return "", false, nil
	}
	now := e.nowStr()
	var netID string
	err := e.db.QueryRowContext(ctx, `UPDATE pairing_tokens SET used_at = ?, used_by_agent = ?
		WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		RETURNING network_id`, now, agentID, pairingHash(tok), now).Scan(&netID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return netID, true, nil
}

// AgentRevoked diz se o agente foi removido pela interface. Agente que o banco
// não conhece não está revogado (pode ser de antes desta versão); o de uma rede
// excluída continua em revoked_agents.
func (e *Engine) AgentRevoked(ctx context.Context, id string) (bool, error) {
	var revoked bool
	err := e.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM agents WHERE id = ?1 AND revoked_at IS NOT NULL)
		OR EXISTS (SELECT 1 FROM revoked_agents WHERE agent_id = ?1)`, id).Scan(&revoked)
	return revoked, err
}

// RevokeAgent remove o agente da rede: o certificado dele deixa de valer, ele
// fica offline e os aparelhos que só ele via passam a "desconhecido". Histórico
// e aparelhos ficam. ErrNotFound se o agente não é da rede ou já foi removido.
func (e *Engine) RevokeAgent(ctx context.Context, networkID, agentID string) error {
	now := e.nowStr()
	res, err := e.db.ExecContext(ctx, `UPDATE agents SET revoked_at = ? WHERE id = ? AND network_id = ? AND revoked_at IS NULL`,
		now, agentID, networkID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return e.AgentOffline(ctx, agentID, e.now())
}

// NetworkName devolve o nome da rede (vazio se ela não existe).
func (e *Engine) NetworkName(ctx context.Context, id string) (string, error) {
	var name string
	err := e.db.QueryRowContext(ctx, `SELECT name FROM networks WHERE id = ?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}
