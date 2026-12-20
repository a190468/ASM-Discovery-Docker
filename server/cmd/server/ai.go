package main

import (
	"log/slog"
	"path/filepath"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// setupAI prepara a análise com Claude: a chave mestra que cifra a chave da
// API no banco e a ANTHROPIC_API_KEY do ambiente. Sem chave mestra o servidor
// sobe do mesmo jeito; só não dá para guardar a chave pela tela.
func setupAI(db *store.DB, ac agentConfig, logger *slog.Logger) *ai.Service {
	vault, err := crypto.OpenVault(crypto.VaultOptions{
		KeyFile:       ac.MasterKeyFile,
		Key:           ac.MasterKey,
		GeneratedFile: filepath.Join(ac.DataDir, "keys", "master.key"),
	})
	opts := ai.Options{Vault: vault, EnvKey: ac.AnthropicKey, BaseURL: ac.AnthropicBaseURL}
	switch {
	case err != nil:
		logger.Error("chave mestra indisponível: a chave da Anthropic não pode ser guardada pela tela", "err", err)
		opts.Vault, opts.VaultError = nil, err.Error()
	case vault.Source == crypto.VaultSourceGenerated:
		logger.Info("chave mestra gerada na pasta de dados (keys/master.key); para separar dos backups do banco, use ASM_MASTER_KEY_FILE")
	}
	if ac.AnthropicBaseURL != "" {
		logger.Warn("ASM_ANTHROPIC_BASE_URL definido: a análise com Claude fala com outro endereço (uso de teste)", "url", ac.AnthropicBaseURL)
	}
	return ai.New(db.DB, opts)
}
