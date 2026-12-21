package inventory

import (
	"context"
	"encoding/json"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// LogRetention é por quanto tempo a auditoria e o consumo da API ficam
// guardados (§6.6). O histórico dos aparelhos não expira (decisão do André,
// 2026-12-21: limpeza conservadora, paridade com a v0.8.5).
const LogRetention = 730 * 24 * time.Hour

// retentionMargin afasta o corte do limite do trigger da migration 0016, que
// usa o relógio do SQLite: assim a purga nunca esbarra nele.
const retentionMargin = 24 * time.Hour

const purgeBatch = 5000

// PurgeResult conta o que a purga de registros antigos apagou.
type PurgeResult struct {
	Audit    int64 `json:"audit"`
	APIUsage int64 `json:"api_usage"`
}

// PurgeLogs apaga, em lotes, a auditoria e o consumo da API com mais de
// LogRetention. Quando apaga algo, deixa uma linha retention.purge na
// própria auditoria com as contagens e o corte.
func (e *Engine) PurgeLogs(ctx context.Context) (PurgeResult, error) {
	var r PurgeResult
	cut := store.FormatTime(e.now().Add(-LogRetention - retentionMargin))
	for _, t := range []struct {
		n   *int64
		sql string
	}{
		{&r.Audit, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE created_at < ? LIMIT ?)`},
		{&r.APIUsage, `DELETE FROM api_usage WHERE id IN (SELECT id FROM api_usage WHERE at < ? LIMIT ?)`},
	} {
		for {
			res, err := e.db.ExecContext(ctx, t.sql, cut, purgeBatch)
			if err != nil {
				return r, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return r, err
			}
			*t.n += n
			if n < purgeBatch {
				break
			}
		}
	}
	if r.Audit+r.APIUsage > 0 {
		detail, _ := json.Marshal(map[string]any{"audit": r.Audit, "api_usage": r.APIUsage, "before": cut})
		if _, err := e.db.ExecContext(ctx, `INSERT INTO audit_log (created_at, action, detail_json) VALUES (?, 'retention.purge', ?)`,
			store.FormatTime(e.now()), string(detail)); err != nil {
			return r, err
		}
	}
	return r, nil
}
