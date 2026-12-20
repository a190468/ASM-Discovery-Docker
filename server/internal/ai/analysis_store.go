package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// analysisRecord é uma linha de vuln_analyses.
type analysisRecord struct {
	ID          int64
	NetworkID   string
	DeviceID    string
	UserID      string
	Level       string
	Model       string
	ServedModel string
	Text        string
	Hash        string
	CVEsSent    int
	Warning     string
	Cost        float64
	Error       string
	Candidates  []Candidate
	Result      *Result
}

// HistoryValue é o new_value do evento "analyzed" no histórico: "sim
// provável enviadas" (o texto é montado na exibição).
func HistoryValue(yes, likely, sent int) string { return fmt.Sprintf("%d %d %d", yes, likely, sent) }

// save grava a análise. Com sucesso, também o evento no histórico do aparelho
// (origem Análise), numa transação.
func (a *Analyzer) save(ctx context.Context, rec *analysisRecord) (int64, error) {
	cands, err := json.Marshal(rec.Candidates)
	if err != nil {
		return 0, err
	}
	if rec.Candidates == nil {
		cands = []byte("[]")
	}
	now := store.FormatTime(a.now()) // mesmo formato do inventário (a linha do tempo lê device_history)
	status := "ok"
	var result any
	summary := ""
	yes, likely := 0, 0
	if rec.Result == nil {
		status = "failed"
	} else {
		b, err := json.Marshal(rec.Result)
		if err != nil {
			return 0, err
		}
		result, summary, yes, likely = string(b), rec.Result.Summary, rec.Result.Yes, rec.Result.Likely
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO vuln_analyses (network_id, device_id, analyzed_at, user_id, level, model, served_model,
		status, error, candidates_json, result_json, summary, applies_yes, applies_likely, cves_sent, sent_text, sent_hash, sent_bytes,
		private_warning, cost_usd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.NetworkID, rec.DeviceID, now, nullStr(rec.UserID), rec.Level, rec.Model, rec.ServedModel, status, nullStr(rec.Error),
		string(cands), result, summary, yes, likely, rec.CVEsSent, rec.Text, rec.Hash, len(rec.Text), nullStr(rec.Warning), rec.Cost)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if status == "ok" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_history (device_id, created_at, observed_at, origin, kind, new_value, ref)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, rec.DeviceID, now, now, historyOrigin, historyKind,
			HistoryValue(yes, likely, rec.CVEsSent), fmt.Sprint(id)); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	rec.ID = id
	return id, nil
}

// PurgeTexts apaga o texto enviado das análises com mais de 90 dias. O
// hash e o tamanho ficam (decisão do André, 2026-12-19).
func (a *Analyzer) PurgeTexts(ctx context.Context) (int64, error) {
	now := a.now().UTC()
	res, err := a.db.ExecContext(ctx, `UPDATE vuln_analyses SET sent_text = NULL, text_purged_at = ?
		WHERE sent_text IS NOT NULL AND analyzed_at < ?`, store.FormatTime(now), store.FormatTime(now.Add(-textRetention)))
	if err != nil {
		return 0, err
	}
	if err := a.nvd.PurgeCache(ctx); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Analysis é uma análise gravada, como a tela lê depois.
type Analysis struct {
	ID           int64   `json:"id"`
	NetworkID    string  `json:"network_id"`
	DeviceID     string  `json:"device_id"`
	AnalyzedAt   string  `json:"analyzed_at"`
	Level        string  `json:"level"`
	Model        string  `json:"model"`
	ServedModel  string  `json:"served_model"`
	Status       string  `json:"status"`
	Error        string  `json:"error,omitempty"`
	Summary      string  `json:"summary"`
	Yes          int     `json:"yes"`
	Likely       int     `json:"likely"`
	CVEsSent     int     `json:"cves_sent"`
	SentText     *string `json:"sent_text"`
	SentHash     string  `json:"sent_hash"`
	SentBytes    int     `json:"sent_bytes"`
	Warning      string  `json:"private_warning,omitempty"`
	CostUSD      float64 `json:"cost_usd"`
	TextPurgedAt string  `json:"text_purged_at,omitempty"`
	Result       *Result `json:"result,omitempty"`
}

// ErrNoAnalysis: análise inexistente.
var ErrNoAnalysis = errors.New("análise não encontrada")

const analysisCols = `id, network_id, device_id, analyzed_at, level, model, served_model, status, COALESCE(error,''), summary,
	applies_yes, applies_likely, cves_sent, sent_text, sent_hash, sent_bytes, COALESCE(private_warning,''), cost_usd,
	COALESCE(text_purged_at,''), COALESCE(result_json,'')`

func scanAnalysis(sc interface{ Scan(...any) error }) (Analysis, error) {
	var x Analysis
	var text sql.NullString
	var result string
	if err := sc.Scan(&x.ID, &x.NetworkID, &x.DeviceID, &x.AnalyzedAt, &x.Level, &x.Model, &x.ServedModel, &x.Status, &x.Error,
		&x.Summary, &x.Yes, &x.Likely, &x.CVEsSent, &text, &x.SentHash, &x.SentBytes, &x.Warning, &x.CostUSD, &x.TextPurgedAt, &result); err != nil {
		return x, err
	}
	if text.Valid {
		x.SentText = &text.String
	}
	if result != "" {
		var r Result
		if json.Unmarshal([]byte(result), &r) == nil {
			x.Result = &r
		}
	}
	return x, nil
}

// DeviceAnalyses lista as análises de um aparelho, da mais nova para a mais
// antiga, sem o texto enviado nem o resultado.
func (a *Analyzer) DeviceAnalyses(ctx context.Context, deviceID string) ([]Analysis, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT `+analysisCols+` FROM vuln_analyses WHERE device_id = ? ORDER BY analyzed_at DESC, id DESC LIMIT 50`, deviceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Analysis{}
	for rows.Next() {
		x, err := scanAnalysis(rows)
		if err != nil {
			return nil, err
		}
		x.SentText, x.Result = nil, nil
		out = append(out, x)
	}
	return out, rows.Err()
}

// GetAnalysis devolve uma análise inteira (com o texto enviado, se ainda não
// passou de 90 dias).
func (a *Analyzer) GetAnalysis(ctx context.Context, id int64) (Analysis, error) {
	x, err := scanAnalysis(a.db.QueryRowContext(ctx, `SELECT `+analysisCols+` FROM vuln_analyses WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return x, ErrNoAnalysis
	}
	return x, err
}
