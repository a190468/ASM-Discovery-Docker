package ai

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func newVault(t *testing.T) *crypto.Vault {
	t.Helper()
	v, err := crypto.OpenVault(crypto.VaultOptions{Key: strings.Repeat("m", 40)})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLevelsAndPrices(t *testing.T) {
	if l := LevelByID("rapida"); l.Model != "claude-haiku-5-5" || l.Fallback || l.MaxCVEs != 10 || l.Effort != "low" {
		t.Fatalf("rapida = %+v", l)
	}
	if l := LevelByID("qualquer"); l.ID != "profunda" || l.Model != "claude-opus-5-5" || !l.Fallback || l.MaxTokens != 16000 {
		t.Fatalf("padrão = %+v", l)
	}
	// 1 milhão de tokens de entrada e de saída no Opus 5.5 = 4 + 20.
	if c := Cost("claude-opus-5-5", 1_000_000, 1_000_000); math.Abs(c-24) > 1e-9 {
		t.Fatalf("custo opus = %v", c)
	}
	// O reserva que respondeu define o preço; modelo desconhecido cai na família.
	if p := PriceOf("claude-sonnet-9"); p.In != 2 {
		t.Fatalf("família sonnet = %+v", p)
	}
	if p := PriceOf("modelo-novo"); p.In != 5 || p.Out != 25 {
		t.Fatalf("desconhecido = %+v", p)
	}
	// Estimativa: 3500 bytes ≈ 1000 tokens de entrada + 3000 de saída no Haiku.
	if e := EstimateUSD(LevelByID("rapida"), 3500); math.Abs(e-(1000*0.10+3000*0.50)/1e6) > 1e-12 {
		t.Fatalf("estimativa = %v", e)
	}
	if MaskKey("sk-ant-api03-abcdefghijklmnop-WXYZ") != "sk-ant-…WXYZ" || MaskKey("curta") != "…" || MaskKey("") != "" {
		t.Fatal("máscara")
	}
}

func TestKeyStorage(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	s := New(db.DB, Options{Vault: newVault(t)})
	st, err := s.Settings(ctx, true)
	if err != nil || st.Enabled || st.KeySource != KeySourceNone || !st.CanStore || st.Ready() {
		t.Fatalf("inicial: %+v %v", st, err)
	}
	if err := s.SetKey(ctx, "  "); !errors.Is(err, ErrBadKey) {
		t.Fatalf("vazia: %v", err)
	}
	if err := s.SetKey(ctx, "sk-ant com espaço"); !errors.Is(err, ErrBadKey) {
		t.Fatalf("espaço: %v", err)
	}
	if err := s.SetKey(ctx, " sk-ant-api03-segredo-1234 "); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'ai.key'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "segredo") || !strings.HasPrefix(raw, "v1:") {
		t.Fatalf("chave em texto aberto no banco: %s", raw)
	}
	if err := s.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Settings(ctx, true)
	if !st.Ready() || st.KeySource != KeySourceDB || st.KeyMasked != "sk-ant-…1234" {
		t.Fatalf("com chave: %+v", st)
	}
	if st, _ = s.Settings(ctx, false); st.KeyMasked != "" {
		t.Fatal("máscara sem permissão")
	}

	// A chave do banco vence a do ambiente; apagada, a do ambiente vale.
	s2 := New(db.DB, Options{Vault: newVault(t), EnvKey: "sk-ant-do-ambiente-9999"})
	if st, _ := s2.Settings(ctx, true); st.KeySource != KeySourceDB {
		t.Fatalf("banco vence: %+v", st)
	}
	if err := s2.DeleteKey(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := s2.Settings(ctx, true); st.KeySource != KeySourceEnv || st.KeyMasked != "sk-ant-…9999" {
		t.Fatalf("ambiente: %+v", st)
	}

	// Sem chave mestra não guarda; com chave mestra trocada, avisa.
	s3 := New(db.DB, Options{VaultError: "sem chave"})
	if err := s3.SetKey(ctx, "sk-ant-x-12345678"); !errors.Is(err, ErrNoVault) {
		t.Fatalf("sem vault: %v", err)
	}
	if err := s.SetKey(ctx, "sk-ant-api03-segredo-1234"); err != nil {
		t.Fatal(err)
	}
	other, _ := crypto.OpenVault(crypto.VaultOptions{Key: strings.Repeat("z", 40)})
	if st, _ := New(db.DB, Options{Vault: other}).Settings(ctx, true); !st.KeyError || st.KeySource != KeySourceNone {
		t.Fatalf("chave mestra trocada: %+v", st)
	}
}

func TestTestKey(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	var gotKey, gotVersion string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		gotKey, gotVersion = r.Header.Get("Authorization"), r.Header.Get("Anthropic-Version")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-opus-5-5","type":"model","display_name":"Claude Opus 5.5","created_at":"2026-11-01T00:00:00Z"}],"has_more":false,"first_id":"claude-opus-5-5","last_id":"claude-opus-5-5"}`))
			return
		}
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
	}))
	defer srv.Close()

	s := New(db.DB, Options{Vault: newVault(t), BaseURL: srv.URL})
	if r := s.TestKey(ctx); r.State != "no_key" {
		t.Fatalf("sem chave: %+v", r)
	}
	if err := s.SetKey(ctx, "sk-ant-api03-teste-0001"); err != nil {
		t.Fatal(err)
	}
	if r := s.TestKey(ctx); r.State != "ok" || gotKey != "Bearer sk-ant-api03-teste-0001" || gotVersion != "2026-10-21" {
		t.Fatalf("válida: %+v key=%q version=%q", r, gotKey, gotVersion)
	}
	status = http.StatusUnauthorized
	if r := s.TestKey(ctx); r.State != "invalid" || r.Status != 401 {
		t.Fatalf("recusada: %+v", r)
	}
	status = http.StatusInternalServerError
	if r := s.TestKey(ctx); r.State != "error" {
		t.Fatalf("erro: %+v", r)
	}
}

func TestUsage(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	loc := time.FixedZone("BRT", -3*3600)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, loc)
	clock := now
	s := New(db.DB, Options{Now: func() time.Time { return clock }})
	if _, err := db.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES ('net_a', 'A', '2026-01-01T00:00:00Z'), ('net_b', 'B', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	add := func(kind, net, model string, in, out int64) {
		t.Helper()
		id, err := s.UsageStart(ctx, kind, net, "dev_1", "Roteador", "claude-opus-5-5", "usr_1")
		if err != nil {
			t.Fatal(err)
		}
		if in > 0 || out > 0 {
			if err := s.UsageAdd(ctx, id, model, in, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Mês passado (30/11 23h em Brasília = 01/12 02h UTC, mas ainda é novembro aqui).
	clock = time.Date(2026, 11, 30, 23, 0, 0, 0, loc)
	add(KindAnalysis, "net_a", "claude-opus-5-5", 1_000_000, 0)
	clock = now
	add(KindAnalysis, "net_a", "claude-sonnet-5-5", 1_000_000, 0) // US$ 2 (reserva: preço do Sonnet)
	add(KindScan, "net_a", "claude-opus-5-5", 0, 100_000)         // US$ 2
	add(KindScan, "net_b", "claude-opus-5-5", 500_000, 0)         // US$ 2
	add(KindAnalysis, "net_b", "", 0, 0)                          // sem resposta: não conta

	u, err := s.Usage(ctx, Scope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	if u.Month != "2026-12" || u.All.Count != 3 || math.Abs(u.All.CostUSD-6) > 1e-9 || u.Analysis.Count != 1 || u.Scan.Count != 2 {
		t.Fatalf("tudo: %+v", u)
	}
	if len(u.Recent) != 4 || u.Recent[0].NetworkID != "net_b" || u.Recent[3].Model != "claude-opus-5-5" {
		t.Fatalf("recentes: %+v", u.Recent)
	}
	// Só a rede A: a análise e o scan deste mês.
	u, _ = s.Usage(ctx, Scope{Networks: []string{"net_a"}})
	if u.All.Count != 2 || math.Abs(u.All.CostUSD-4) > 1e-9 || len(u.Recent) != 3 {
		t.Fatalf("rede A: %+v", u)
	}
	// Sem rede nenhuma: nada.
	if u, _ = s.Usage(ctx, Scope{}); u.All.Count != 0 || len(u.Recent) != 0 {
		t.Fatalf("sem redes: %+v", u)
	}
}
