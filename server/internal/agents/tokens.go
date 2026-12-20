package agents

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

// Tokens guarda tokens de pareamento de uso único. Só o hash fica em memória.
type Tokens struct {
	mu     sync.Mutex
	byHash map[string]time.Time // hash → expira em (zero = sem prazo)
	now    func() time.Time
}

// NewTokens cria o repositório. now padrão: time.Now.
func NewTokens(now func() time.Time) *Tokens {
	if now == nil {
		now = time.Now
	}
	return &Tokens{byHash: map[string]time.Time{}, now: now}
}

// Issue gera um token novo. ttl <= 0 significa sem prazo (bootstrap standalone,
// válido até ser usado ou o servidor reiniciar).
func (t *Tokens) Issue(ttl time.Duration) string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	var exp time.Time
	if ttl > 0 {
		exp = t.now().Add(ttl)
	}
	t.mu.Lock()
	t.byHash[hash(tok)] = exp
	t.mu.Unlock()
	return tok
}

// Consume valida e invalida o token numa única operação.
func (t *Tokens) Consume(tok string) bool {
	if tok == "" {
		return false
	}
	h := hash(tok)
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.byHash[h]
	if !ok {
		return false
	}
	delete(t.byHash, h)
	return exp.IsZero() || t.now().Before(exp)
}

func hash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// Redeemer consome um token de pareamento e diz em qual rede o agente entra
// (vazio = rede padrão). ok=false: token inválido, vencido ou já usado.
type Redeemer interface {
	Redeem(ctx context.Context, tok, agentID string) (networkID string, ok bool, err error)
}

// Redeem implementa Redeemer para os tokens em memória (bootstrap standalone,
// sempre na rede padrão).
func (t *Tokens) Redeem(_ context.Context, tok, _ string) (string, bool, error) {
	return "", t.Consume(tok), nil
}

// Redeemers tenta cada Redeemer em ordem. Um token só existe num deles, então
// o primeiro que aceitar é o dono.
type Redeemers []Redeemer

// Redeem implementa Redeemer.
func (rs Redeemers) Redeem(ctx context.Context, tok, agentID string) (string, bool, error) {
	for _, r := range rs {
		if r == nil {
			continue
		}
		net, ok, err := r.Redeem(ctx, tok, agentID)
		if err != nil || ok {
			return net, ok, err
		}
	}
	return "", false, nil
}
