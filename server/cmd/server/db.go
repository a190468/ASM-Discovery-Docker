package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
	"github.com/a190468/asm-discovery-docker/server/internal/vendors"
)

// openDB abre o banco em DataDir/asm.db e sobe as migrations pendentes (com
// backup .bak antes, se o banco já tinha schema).
func openDB(ctx context.Context, dataDir string, logger *slog.Logger) (*store.DB, error) {
	path := filepath.Join(dataDir, store.FileName)
	db, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	from, err := db.Version(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	bak, err := db.Migrate(ctx)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrar banco %s: %w", path, err)
	}
	if to := store.Latest(); to != from {
		logger.Info("banco migrado", "path", path, "from", from, "to", to, "backup", bak)
	}
	return db, nil
}

// purgeLoop aplica a retenção (§6.6) uma vez por dia (e no início): resultados
// brutos (90 dias), auditoria e consumo da API (2 anos).
func purgeLoop(ctx context.Context, e *inventory.Engine, logger *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		if n, err := e.PurgeRaw(ctx); err != nil {
			if ctx.Err() == nil {
				logger.Error("purga de resultados brutos falhou", "err", err)
			}
		} else if n > 0 {
			logger.Info("resultados brutos expirados apagados", "count", n)
		}
		if r, err := e.PurgeLogs(ctx); err != nil {
			if ctx.Err() == nil {
				logger.Error("purga da auditoria e do consumo da API falhou", "err", err)
			}
		} else if r.Audit+r.APIUsage > 0 {
			logger.Info("registros com mais de 2 anos apagados", "audit", r.Audit, "api_usage", r.APIUsage)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runMigrate implementa `asm-server migrate status|up|down [versão]`.
// down sem versão desce um passo. Toda mudança gera backup .bak antes.
func runMigrate(args []string, ac agentConfig, stdout, stderr io.Writer) int {
	ctx := context.Background()
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	db, err := store.Open(filepath.Join(ac.DataDir, store.FileName))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = db.Close() }()
	cur, err := db.Version(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	var target int
	switch sub {
	case "status":
		_, _ = fmt.Fprintf(stdout, "banco %s: schema v%d (binário conhece até v%d)\n", db.Path(), cur, store.Latest())
		return 0
	case "up":
		target = store.Latest()
	case "down":
		target = cur - 1
		if len(args) > 1 {
			if target, err = strconv.Atoi(args[1]); err != nil {
				_, _ = fmt.Fprintf(stderr, "versão inválida %q\n", args[1])
				return 2
			}
		}
	default:
		_, _ = fmt.Fprintf(stderr, "uso: asm-server migrate status|up|down [versão]\n")
		return 2
	}
	bak, err := db.MigrateTo(ctx, target)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "schema v%d → v%d\n", cur, target)
	if bak != "" {
		_, _ = fmt.Fprintf(stdout, "backup: %s\n", bak)
	}
	return 0
}

// autoVendorsDone fecha uma atualização automática de fabricantes: recalcula
// os aparelhos e registra na auditoria (a falha também, como oui.update_failed;
// a janela e a barra lateral mostram o aviso).
func autoVendorsDone(ctx context.Context, e *inventory.Engine, auth *authz.Service, vend *vendors.Store,
	res *vendors.Result, runErr error, logger *slog.Logger) {
	if runErr != nil {
		logger.Warn("atualização automática de fabricantes falhou; nova tentativa em 1 dia", "err", runErr)
		_ = auth.Audit(ctx, authz.Entry{Action: "oui.update_failed", TargetType: "server", TargetID: "oui",
			Detail: map[string]any{"how": "auto", "error": runErr.Error()}})
		return
	}
	changed, err := e.RecomputeVendors(ctx, vend)
	if err != nil {
		logger.Error("recalcular fabricantes", "err", err)
	}
	res.Changed = changed
	logger.Info("fabricantes atualizados automaticamente", "origin", res.Info.Origin, "prefixes", res.Info.Prefixes, "changed", changed)
	_ = auth.Audit(ctx, authz.Entry{Action: "oui.update", TargetType: "server", TargetID: "oui",
		Detail: map[string]any{"how": "auto", "origin": res.Info.Origin, "source": res.Info.Source, "prefixes": res.Info.Prefixes,
			"previous": res.Previous, "changed": changed, "ieee_error": res.IEEEError}})
}
