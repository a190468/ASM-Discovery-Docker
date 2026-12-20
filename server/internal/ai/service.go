package ai

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
)

// Chaves em settings.
const (
	settingEnabled = "ai.enabled"
	settingKey     = "ai.key"
	// keyPurpose amarra o valor cifrado ao seu uso (dado associado do GCM).
	keyPurpose = "ai.key"
)

// Origem da chave em uso.
const (
	KeySourceNone = "none"
	KeySourceDB   = "db"  // guardada pela tela, cifrada no banco
	KeySourceEnv  = "env" // ANTHROPIC_API_KEY no ambiente do servidor
)

// maxKeyLen limita o tamanho aceito de uma chave colada.
const maxKeyLen = 512

// Erros.
var (
	ErrNoVault  = errors.New("o servidor está sem chave mestra para guardar a chave da API")
	ErrBadKey   = errors.New("chave vazia, grande demais ou com caracteres inválidos")
	ErrNoAPIKey = errors.New("nenhuma chave da API Anthropic")
)

// Options configura o serviço.
type Options struct {
	// Vault cifra a chave no banco. nil = só a ANTHROPIC_API_KEY do ambiente.
	Vault *crypto.Vault
	// VaultError explica por que não há Vault (mostrado na tela de Ajustes).
	VaultError string
	// EnvKey: ANTHROPIC_API_KEY do ambiente (usada quando não há chave no banco).
	EnvKey string
	// BaseURL troca o endereço da API (testes com servidor falso).
	BaseURL string
	// HTTPClient para as chamadas à Anthropic. nil = padrão do SDK.
	HTTPClient *http.Client
	// Now permite fixar o relógio em testes.
	Now func() time.Time
}

// Service guarda a chave e o liga/desliga e fala com a Anthropic.
type Service struct {
	db *sql.DB
	o  Options
}

// New cria o serviço sobre o banco do servidor.
func New(db *sql.DB, o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	o.EnvKey = strings.TrimSpace(o.EnvKey)
	return &Service{db: db, o: o}
}

// Settings é o estado dos Ajustes da análise com Claude.
type Settings struct {
	Enabled bool `json:"enabled"`
	// KeySource: none, db ou env.
	KeySource string `json:"key_source"`
	// KeyMasked: sk-ant-…abcd (só para o owner; vazio para os outros).
	KeyMasked string `json:"key_masked,omitempty"`
	// CanStore: há chave mestra, então dá para guardar a chave pela tela.
	CanStore bool `json:"can_store"`
	// VaultSource: file, env ou generated (de onde veio a chave mestra).
	VaultSource string `json:"vault_source,omitempty"`
	VaultError  string `json:"vault_error,omitempty"`
	// KeyError: há chave no banco, mas ela não abre com a chave mestra atual.
	KeyError bool `json:"key_error,omitempty"`
}

// Ready diz se a análise pode ser usada: ligada e com chave.
func (s Settings) Ready() bool { return s.Enabled && s.KeySource != KeySourceNone }

func (s *Service) getSetting(ctx context.Context, key string) (string, error) {
	var v sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v.String, err
}

func (s *Service) putSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// key devolve a chave em uso e de onde veio. A do banco vence a do ambiente.
func (s *Service) key(ctx context.Context) (key, source string, decryptErr bool, err error) {
	sealed, err := s.getSetting(ctx, settingKey)
	if err != nil {
		return "", "", false, err
	}
	if sealed != "" {
		if s.o.Vault != nil {
			if plain, err := s.o.Vault.Open(keyPurpose, sealed); err == nil {
				return string(plain), KeySourceDB, false, nil
			}
		}
		decryptErr = true
	}
	if s.o.EnvKey != "" {
		return s.o.EnvKey, KeySourceEnv, decryptErr, nil
	}
	return "", KeySourceNone, decryptErr, nil
}

// Settings lê o estado. withKey inclui a chave mascarada (só para o owner).
func (s *Service) Settings(ctx context.Context, withKey bool) (Settings, error) {
	en, err := s.getSetting(ctx, settingEnabled)
	if err != nil {
		return Settings{}, err
	}
	k, src, decErr, err := s.key(ctx)
	if err != nil {
		return Settings{}, err
	}
	st := Settings{Enabled: en == "1", KeySource: src, CanStore: s.o.Vault != nil, VaultError: s.o.VaultError, KeyError: decErr}
	if s.o.Vault != nil {
		st.VaultSource = s.o.Vault.Source
	}
	if withKey {
		st.KeyMasked = MaskKey(k)
	}
	return st, nil
}

// SetEnabled liga ou desliga a análise com Claude no servidor inteiro.
func (s *Service) SetEnabled(ctx context.Context, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return s.putSetting(ctx, settingEnabled, v)
}

// SetKey guarda (ou troca) a chave, cifrada. Nunca em texto aberto.
func (s *Service) SetKey(ctx context.Context, key string) error {
	key = strings.TrimSpace(key)
	if key == "" || len(key) > maxKeyLen || !utf8.ValidString(key) || strings.ContainsAny(key, " \t\r\n\x00") {
		return ErrBadKey
	}
	if s.o.Vault == nil {
		return ErrNoVault
	}
	sealed, err := s.o.Vault.Seal(keyPurpose, []byte(key))
	if err != nil {
		return err
	}
	return s.putSetting(ctx, settingKey, sealed)
}

// DeleteKey apaga a chave guardada no banco. A do ambiente, se houver, passa
// a valer.
func (s *Service) DeleteKey(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, settingKey)
	return err
}

// MaskKey mostra só o começo e o fim da chave (MaskedKey do original).
func MaskKey(k string) string {
	switch {
	case k == "":
		return ""
	case len(k) <= 8:
		return "…"
	}
	return k[:7] + "…" + k[len(k)-4:]
}

// Client devolve um cliente da Anthropic com a chave em uso. Sem chave:
// ErrNoAPIKey.
func (s *Service) Client(ctx context.Context) (anthropic.Client, error) {
	k, _, _, err := s.key(ctx)
	if err != nil {
		return anthropic.Client{}, err
	}
	if k == "" {
		return anthropic.Client{}, ErrNoAPIKey
	}
	return s.clientFor(k), nil
}

func (s *Service) clientFor(key string) anthropic.Client {
	opts := []option.RequestOption{option.WithoutEnvironmentDefaults(), option.WithAPIKey(key)}
	if s.o.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(s.o.BaseURL))
	}
	if s.o.HTTPClient != nil {
		opts = append(opts, option.WithHTTPClient(s.o.HTTPClient))
	}
	return anthropic.NewClient(opts...)
}

// KeyTest é o resultado do teste da chave (ApiUsageWindow.TestKey).
type KeyTest struct {
	// State: ok, invalid, error ou no_key.
	State  string `json:"state"`
	Status int    `json:"status,omitempty"`
}

// TestKey confere se a chave ainda é aceita. GET /v1/models não gera custo e
// responde 401 se a chave foi apagada ou desativada. A API não informa
// validade nem saldo.
func (s *Service) TestKey(ctx context.Context) KeyTest {
	c, err := s.Client(ctx)
	if err != nil {
		return KeyTest{State: "no_key"}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = c.Models.List(ctx, anthropic.ModelListParams{Limit: anthropic.Int(1)}, option.WithMaxRetries(0))
	if err == nil {
		return KeyTest{State: "ok", Status: http.StatusOK}
	}
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden {
			return KeyTest{State: "invalid", Status: apiErr.StatusCode}
		}
		return KeyTest{State: "error", Status: apiErr.StatusCode}
	}
	return KeyTest{State: "error"}
}
