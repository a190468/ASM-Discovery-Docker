package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/crypto"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/priority"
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

// setupAnalyzer prepara o Analisar aparelho: NVD com cache, sessões de
// análise, auditoria ai.analyze e a purga diária do texto enviado (90 dias).
func setupAnalyzer(ctx context.Context, db *store.DB, nvd *ai.NVD, svc *ai.Service, auth *authz.Service, logger *slog.Logger) *ai.Analyzer {
	audit := func(ctx context.Context, userID, networkID, deviceID string, detail map[string]any) {
		if err := auth.Audit(ctx, authz.Entry{ActorUserID: userID, NetworkID: networkID, Action: "ai.analyze",
			TargetType: "device", TargetID: deviceID, Detail: detail}); err != nil {
			logger.Error("auditoria", "action", "ai.analyze", "err", err)
		}
	}
	an := ai.NewAnalyzer(ctx, svc, nvd, audit, logger)
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			if n, err := an.PurgeTexts(ctx); err != nil {
				if ctx.Err() == nil {
					logger.Error("purga do texto das análises falhou", "err", err)
				}
			} else if n > 0 {
				logger.Info("texto de análises com mais de 90 dias apagado (o hash fica)", "count", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return an
}

// setupActiveScanner prepara o Scan ativo: o Control manda as verificações
// ao agente e avisa a tela; auditoria active_scan.start, .stop e .done.
func setupActiveScanner(ctx context.Context, svc *ai.Service, ctrl *control.Control, auth *authz.Service, logger *slog.Logger) *ai.ActiveScanner {
	audit := func(ctx context.Context, action, userID, networkID, deviceID string, detail map[string]any) {
		if err := auth.Audit(ctx, authz.Entry{ActorUserID: userID, NetworkID: networkID, Action: action,
			TargetType: "device", TargetID: deviceID, Detail: detail}); err != nil {
			logger.Error("auditoria", "action", action, "err", err)
		}
	}
	return ai.NewActiveScanner(ctx, svc, ctrl, audit, ctrl.PublishActive, logger)
}

// setupNVD cria o cliente do NVD (cache e fila de 6,5 s) dividido entre o
// Analisar aparelho e a busca de falhas do firmware do roteador.
func setupNVD(db *store.DB, ac agentConfig, logger *slog.Logger) *ai.NVD {
	if ac.NVDBaseURL != "" {
		logger.Warn("ASM_NVD_BASE_URL definido: a busca de CVEs fala com outro endereço (uso de teste)", "url", ac.NVDBaseURL)
	}
	return ai.NewNVD(db.DB, ac.NVDBaseURL, nil, nil)
}

// setupFirmware prepara o cruzamento do firmware do roteador com CVE/KEV e
// liga o catálogo KEV guardado ao Analisar aparelho e aos achados do Shodan.
func setupFirmware(ctx context.Context, nvd *ai.NVD, ac agentConfig, engine *inventory.Engine, an *ai.Analyzer, logger *slog.Logger) *fwvuln.Service {
	var urls []string
	if ac.KEVURL != "" {
		logger.Warn("ASM_KEV_URL definido: o catálogo KEV vem de outro endereço (uso de teste)", "url", ac.KEVURL)
		urls = []string{ac.KEVURL}
	}
	kev := fwvuln.NewKEV(nvd, urls, nil)
	engine.SetKEV(kev.Added)
	an.KEV = kev.Added
	return fwvuln.NewService(ctx, &fwvuln.Lookup{NVD: nvd, KEV: kev}, engine, logger)
}

// setupPriority prepara a fila de prioridades (regra sem IA) com o catálogo
// KEV do cruzamento do firmware.
func setupPriority(ctx context.Context, db *store.DB, ac agentConfig, engine *inventory.Engine, fw *fwvuln.Service, logger *slog.Logger) *priority.Service {
	if ac.CVERecordURL != "" || ac.EPSSURL != "" {
		logger.Warn("dados das CVEs vêm de outro endereço (uso de teste)", "records", ac.CVERecordURL, "epss", ac.EPSSURL)
	}
	return priority.NewService(ctx, priority.Options{DB: db.DB, Engine: engine, KEV: fw.KEV(), Logger: logger,
		RecordURL: ac.CVERecordURL, EPSSURL: ac.EPSSURL})
}
