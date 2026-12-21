package inventory

import (
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestPurgeLogs(t *testing.T) {
	te := newTest(t)
	// O trigger da migration 0016 usa o relógio do SQLite: o teste roda com o
	// relógio real para os dois concordarem.
	te.now = time.Now().UTC()
	day := 24 * time.Hour
	ages := []time.Duration{800 * day, 732 * day, 729 * day, 10 * day}
	for _, age := range ages {
		at := store.FormatTime(te.now.Add(-age))
		if _, err := te.db.ExecContext(ctx, `INSERT INTO audit_log (created_at, action) VALUES (?, 'auth.login')`, at); err != nil {
			t.Fatal(err)
		}
		if _, err := te.db.ExecContext(ctx, `INSERT INTO api_usage (at, kind, model, input_tokens, output_tokens, cost_usd)
			VALUES (?, 'analise', 'm', 1, 1, 0.01)`, at); err != nil {
			t.Fatal(err)
		}
	}

	// A aplicação não consegue apagar auditoria recente, nem por engano.
	_, err := te.db.ExecContext(ctx, `DELETE FROM audit_log WHERE action = 'auth.login'`)
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("DELETE de auditoria recente deveria falhar no trigger: %v", err)
	}

	r, err := te.e.PurgeLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.Audit != 2 || r.APIUsage != 2 {
		t.Fatalf("apagou %+v, quer 2 de cada (800 e 732 dias)", r)
	}
	var left, purge int
	if err := te.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_usage`).Scan(&left); err != nil || left != 2 {
		t.Fatalf("api_usage restante %d (%v), quer 2", left, err)
	}
	if err := te.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'retention.purge'`).Scan(&purge); err != nil || purge != 1 {
		t.Fatalf("linha retention.purge: %d (%v)", purge, err)
	}

	// Segunda rodada não acha nada e não registra outra linha.
	if r, err := te.e.PurgeLogs(ctx); err != nil || r.Audit+r.APIUsage != 0 {
		t.Fatalf("segunda purga: %+v %v", r, err)
	}
	if err := te.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'retention.purge'`).Scan(&purge); err != nil || purge != 1 {
		t.Fatalf("linha retention.purge repetida: %d", purge)
	}
}
