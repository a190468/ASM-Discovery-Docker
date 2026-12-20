package ai

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// Tipos de uso da API.
const (
	KindAnalysis = "analise"
	KindScan     = "scan"
)

// UsageStart abre uma linha de uso e devolve o id. O custo entra quando a
// resposta chegar (UsageAdd), porque recusa e corte também são cobrados.
func (s *Service) UsageStart(ctx context.Context, kind, networkID, assetID, deviceName, model, userID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_usage (at, kind, network_id, asset_id, device_name, model, user_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, s.o.Now().UTC().Format(time.RFC3339), kind, nullStr(networkID), nullStr(assetID),
		deviceName, model, nullStr(userID))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UsageAdd soma os tokens e o custo de uma resposta à linha aberta. model é o
// que respondeu (pode ser o reserva), e o custo usa o preço dele.
func (s *Service) UsageAdd(ctx context.Context, id int64, model string, in, out int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_usage SET model = ?, input_tokens = input_tokens + ?,
		output_tokens = output_tokens + ?, cost_usd = cost_usd + ? WHERE id = ?`, model, in, out, Cost(model, in, out), id)
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// UsageTotal é o gasto de um tipo no período.
type UsageTotal struct {
	Count   int     `json:"count"`
	CostUSD float64 `json:"cost_usd"`
}

// UsageItem é um uso recente.
type UsageItem struct {
	At         string  `json:"at"`
	Kind       string  `json:"kind"`
	NetworkID  string  `json:"network_id,omitempty"`
	DeviceName string  `json:"device_name"`
	Model      string  `json:"model"`
	CostUSD    float64 `json:"cost_usd"`
}

// Usage é o que a tela Consumo API mostra.
type Usage struct {
	// Month: mês corrente na hora local do servidor (AAAA-MM).
	Month    string      `json:"month"`
	All      UsageTotal  `json:"all"`
	Analysis UsageTotal  `json:"analysis"`
	Scan     UsageTotal  `json:"scan"`
	Recent   []UsageItem `json:"recent"`
}

// RecentMax: quantos usos recentes a tela mostra (kRecentMax do original).
const RecentMax = 5

// Scope limita o Consumo às redes do usuário. All = owner sem filtro de rede
// (inclui usos sem rede).
type Scope struct {
	All      bool
	Networks []string
}

func (sc Scope) where() (string, []any) {
	if sc.All {
		return "", nil
	}
	if len(sc.Networks) == 0 {
		return " AND 0", nil
	}
	args := make([]any, len(sc.Networks))
	for i, n := range sc.Networks {
		args[i] = n
	}
	return " AND network_id IN (?" + strings.Repeat(",?", len(sc.Networks)-1) + ")", args
}

// Usage lê o gasto do mês e os últimos usos. Só contam usos que tiveram
// resposta (input_tokens > 0).
func (s *Service) Usage(ctx context.Context, sc Scope) (Usage, error) {
	now := s.o.Now()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	end := start.AddDate(0, 1, 0)
	out := Usage{Month: start.Format("2006-01"), Recent: []UsageItem{}}
	where, args := sc.where()

	const answered = `(input_tokens > 0 OR output_tokens > 0)`
	q := `SELECT kind, COUNT(*), COALESCE(SUM(cost_usd), 0) FROM api_usage WHERE ` + answered + ` AND at >= ? AND at < ?` + where + ` GROUP BY kind` //nolint:gosec // G202: só marcadores "?"
	rows, err := s.db.QueryContext(ctx, q, append([]any{start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339)}, args...)...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var kind string
		var t UsageTotal
		if err := rows.Scan(&kind, &t.Count, &t.CostUSD); err != nil {
			_ = rows.Close()
			return out, err
		}
		switch kind {
		case KindAnalysis:
			out.Analysis = t
		case KindScan:
			out.Scan = t
		}
		out.All.Count += t.Count
		out.All.CostUSD += t.CostUSD
	}
	if err := rows.Close(); err != nil {
		return out, err
	}

	q = `SELECT at, kind, network_id, device_name, model, cost_usd FROM api_usage WHERE ` + answered + where + ` ORDER BY at DESC, id DESC LIMIT ?` //nolint:gosec // G202: só marcadores "?"
	rows, err = s.db.QueryContext(ctx, q, append(args, RecentMax)...)
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var it UsageItem
		var net sql.NullString
		if err := rows.Scan(&it.At, &it.Kind, &net, &it.DeviceName, &it.Model, &it.CostUSD); err != nil {
			return out, err
		}
		it.NetworkID = net.String
		out.Recent = append(out.Recent, it)
	}
	return out, rows.Err()
}
