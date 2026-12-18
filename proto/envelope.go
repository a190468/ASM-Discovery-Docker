package proto

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Versões do protocolo suportadas por este código. O servidor precisa aceitar
// pelo menos N-1 versões maiores (ARCHITECTURE.md §6.5).
const (
	VersionMin = 1
	VersionMax = 1
)

// Tipos de mensagem do protocolo v1.
const (
	// Agente → servidor (autenticadas pelo certificado mTLS do agente, sem assinatura).
	TypeHello     = "HELLO"
	TypeHeartbeat = "HEARTBEAT"
	TypeResult    = "RESULT"
	TypeCmdAck    = "CMD_ACK"
	// TypeProbeProgress é informativo e efêmero: não passa pelo buffer nem tem ACK.
	TypeProbeProgress = "PROBE_PROGRESS"

	// Servidor → agente, sem assinatura: não mandam o agente fazer nada na rede.
	TypeHelloAck        = "HELLO_ACK"
	TypeUpgradeRequired = "UPGRADE_REQUIRED"
	TypeAck             = "ACK"

	// Servidor → agente, comandos: sempre assinados (ver IsCommand).
	TypePolicy          = "POLICY"
	TypePing            = "PING"
	TypeRunScan         = "RUN_SCAN"
	TypeExecActiveCheck = "EXEC_ACTIVE_CHECK"
	TypeProbePorts      = "PROBE_PORTS"
	TypeRouterCheck     = "ROUTER_CHECK"
	TypeRiskCheck       = "RISK_CHECK"
	TypeIsolationTest   = "ISOLATION_TEST"
)

// IsCommand informa se o tipo é um comando do servidor, que exige assinatura,
// nonce, exp e destinatário.
func IsCommand(t string) bool {
	switch t {
	case TypePolicy, TypePing, TypeRunScan, TypeExecActiveCheck, TypeProbePorts, TypeRouterCheck, TypeRiskCheck, TypeIsolationTest:
		return true
	}
	return false
}

// Envelope é a moldura comum de todas as mensagens.
//
// Campos novos entram como opcionais; receptores ignoram campos desconhecidos.
// Remover ou mudar o significado de um campo exige nova versão maior.
type Envelope struct {
	Type  string `json:"type"`
	Proto int    `json:"proto"`
	// ID é único por mensagem. Em comandos, o agente o devolve em CMD_ACK.cmd_id.
	ID string `json:"id"`
	// TS é o instante de emissão em milissegundos Unix.
	TS int64 `json:"ts"`

	// Campos obrigatórios em comandos (cobertos pela assinatura).
	Exp   int64  `json:"exp,omitempty"`   // validade, ms Unix
	Nonce string `json:"nonce,omitempty"` // contra replay
	To    string `json:"to,omitempty"`    // agent_id de destino
	KID   string `json:"kid,omitempty"`   // id da chave de comando (ver KeyID)
	Sig   string `json:"sig,omitempty"`   // Ed25519, base64url sem padding

	// Payload é guardado byte a byte como chegou: a assinatura cobre esses bytes.
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewID gera um identificador aleatório com prefixo legível (ex.: "cmd_9f2c…").
func NewID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand falhou: %v", err)) // não acontece em Linux
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// New monta um envelope não assinado com o payload serializado.
func New(typ string, proto int, now time.Time, payload any) (*Envelope, error) {
	e := &Envelope{Type: typ, Proto: proto, ID: NewID("msg"), TS: now.UnixMilli()}
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("serializar payload de %s: %w", typ, err)
		}
		e.Payload = raw
	}
	return e, nil
}

// NewCommand monta um comando (ainda sem assinatura) para o agente `to`, válido por ttl.
func NewCommand(typ string, proto int, to string, now time.Time, ttl time.Duration, payload any) (*Envelope, error) {
	if !IsCommand(typ) {
		return nil, fmt.Errorf("%s não é um tipo de comando", typ)
	}
	if to == "" {
		return nil, errors.New("comando sem agente de destino")
	}
	if ttl <= 0 || ttl > MaxCommandTTL {
		return nil, fmt.Errorf("ttl %s fora do intervalo (0, %s]", ttl, MaxCommandTTL)
	}
	e, err := New(typ, proto, now, payload)
	if err != nil {
		return nil, err
	}
	e.ID = NewID("cmd")
	e.Nonce = NewID("n")
	e.To = to
	e.Exp = now.Add(ttl).UnixMilli()
	return e, nil
}

// DecodePayload decodifica o payload em v. Campos desconhecidos são ignorados.
func (e *Envelope) DecodePayload(v any) error {
	if len(e.Payload) == 0 {
		return fmt.Errorf("%s sem payload", e.Type)
	}
	if err := json.Unmarshal(e.Payload, v); err != nil {
		return fmt.Errorf("payload de %s inválido: %w", e.Type, err)
	}
	return nil
}
