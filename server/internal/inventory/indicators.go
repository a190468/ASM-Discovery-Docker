package inventory

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Indicadores da rede (IndicatorsWindow e Inventory.KpiVisits/KpiCompute/
// SaveKpiSnapshot da v0.8.5; /mnt/project-files/xojo-v085/indicadores.md).
// O servidor guarda uma foto por dia (kpi_snapshots) e, na leitura, junta os
// dias por semana (segunda a domingo, no fuso TZ): com o agente sempre ligado,
// de um dia para o outro quase nada muda. Cores, veredito e textos são
// montados na web, como nos riscos.

// KPIMaxVisits é quantas semanas o painel mostra (o original mostrava 5
// visitas; 8 semanas dão cerca de 2 meses de tendência).
const KPIMaxVisits = 8

// KPIServiceRules são as checagens que contam como "serviço de risco exposto"
// (KpiServiceList). router_remote ainda não existe aqui; fica para quando
// vier, sem mudar a conta.
var KPIServiceRules = []string{RuleTelnet, RuleFTP, RuleADB, RuleSMB1, RuleSNMPPublic, RuleUPnPIGD, RuleUPnPMap, "router_remote"}

// KPIVisit é uma foto da rede. Gravada por dia (Day); o painel recebe uma por
// semana (WeekStart..WeekEnd), montada por kpiWeeks. -1 = sem dado.
type KPIVisit struct {
	Day            string `json:"day"` // AAAA-MM-DD no fuso do servidor; na semana, o último dia com foto
	WeekStart      string `json:"week_start,omitempty"`
	WeekEnd        string `json:"week_end,omitempty"`
	Days           int    `json:"days,omitempty"` // dias com foto na semana
	At             string `json:"at"`
	Version        string `json:"version"`
	VersionChanged bool   `json:"version_changed"`
	Current        bool   `json:"current"` // semana em andamento (contém hoje)
	Points         int    `json:"points"`
	High           int    `json:"high"`
	Services       int    `json:"services"`
	Resolved       int    `json:"resolved"`
	New            int    `json:"new"`
	NewCheck       int    `json:"new_check"`
	CovNum         int    `json:"cov_num"`
	CovDen         int    `json:"cov_den"`
}

// Indicators é a resposta do painel.
type Indicators struct {
	NetworkID string `json:"network_id"`
	// Live: a rede tem agente conectado; a foto de hoje foi atualizada agora.
	// Sem agente o painel só lê (no original, "só leitura").
	Live   bool       `json:"live"`
	Max    int        `json:"max"`
	Visits []KPIVisit `json:"visits"` // da mais antiga para a mais recente
}

type kpiDB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (e *Engine) kpiToday() string { return e.KPIDay(e.now()) }

// kpiPrevEnd é o instante da última foto antes do dia ("" = nenhuma).
func kpiPrevEnd(ctx context.Context, q kpiDB, networkID, beforeDay string) (string, error) {
	var t sql.NullString
	err := q.QueryRowContext(ctx, `SELECT MAX(at) FROM kpi_snapshots WHERE network_id = ? AND day < ?`, networkID, beforeDay).Scan(&t)
	return t.String, err
}

// kpiCompute calcula os indicadores de achados no instante at. Achado aberto
// naquele instante = já visto e ainda não resolvido. Pontos: alto 3, médio 2,
// baixo 1. prev = fim da visita anterior ("" deixa resolvidos e novos em -1).
// NewCheck = novos de regras que esta rede nunca tinha tido antes de prev
// (vêm de uma versão nova do app, não da rede).
func kpiCompute(ctx context.Context, q kpiDB, networkID, at, prev string) (KPIVisit, error) {
	v := KPIVisit{At: at, Resolved: -1, New: -1, CovNum: -1, CovDen: -1}
	svc := "'" + strings.Join(KPIServiceRules, "','") + "'"
	err := q.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key IN (`+svc+`) THEN 1 ELSE 0 END), 0)
		FROM findings WHERE network_id = ? AND first_seen_at <= ? AND (resolved_at IS NULL OR resolved_at > ?)`,
		networkID, at, at).Scan(&v.Points, &v.High, &v.Services)
	if err != nil || prev == "" {
		return v, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE network_id = ? AND resolved_at > ? AND resolved_at <= ?`,
		networkID, prev, at).Scan(&v.Resolved); err != nil {
		return v, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE network_id = ? AND first_seen_at > ? AND first_seen_at <= ?`,
		networkID, prev, at).Scan(&v.New); err != nil {
		return v, err
	}
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings f WHERE f.network_id = ? AND f.first_seen_at > ? AND f.first_seen_at <= ?
		AND NOT EXISTS (SELECT 1 FROM findings g WHERE g.network_id = f.network_id AND g.rule_key = f.rule_key AND g.first_seen_at <= ?)`,
		networkID, prev, at, prev).Scan(&v.NewCheck)
	return v, err
}

// saveKPISnapshot grava (ou atualiza) a foto de hoje da rede. Chamado depois
// da sondagem de portas, dos riscos, do roteador, da consulta à internet e ao
// abrir o painel numa rede com agente conectado.
func (e *Engine) saveKPISnapshot(ctx context.Context, q kpiDB, networkID string) error {
	if networkID == "" {
		return nil
	}
	today := e.kpiToday()
	prev, err := kpiPrevEnd(ctx, q, networkID, today)
	if err != nil {
		return err
	}
	v, err := kpiCompute(ctx, q, networkID, e.nowStr(), prev)
	if err != nil {
		return err
	}
	// Cobertura: aparelhos presentes com portas já sondadas sobre os
	// presentes, sem o próprio agente ("Este Mac" no original).
	var den, num int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN COALESCE(d.ports_checked_at, '') <> '' THEN 1 ELSE 0 END), 0)
		FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND d.missed_scans = 0 AND d.presence_state IN ('new', 'online') AND `+notAgent,
		networkID).Scan(&den, &num); err != nil {
		return err
	}
	if den > 0 {
		v.CovNum, v.CovDen = num, den
	}
	_, err = q.ExecContext(ctx, `INSERT OR REPLACE INTO kpi_snapshots (network_id, day, at, app_version, points, high, services,
		resolved, new_count, new_check, cov_num, cov_den) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		networkID, today, v.At, e.version, v.Points, v.High, v.Services, v.Resolved, v.New, v.NewCheck, v.CovNum, v.CovDen)
	return err
}

// saveKPIForAgent grava a foto da rede do agente.
func (e *Engine) saveKPIForAgent(ctx context.Context, tx *sql.Tx, agentID string) error {
	var netID string
	err := tx.QueryRowContext(ctx, `SELECT network_id FROM agents WHERE id = ?`, agentID).Scan(&netID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return e.saveKPISnapshot(ctx, tx, netID)
}

// Indicators devolve as últimas semanas da rede. live = a rede tem agente
// conectado agora (quem sabe é o hub): a foto de hoje é gravada antes. Sem
// agente, só leitura: gravar criaria uma visita que não aconteceu.
func (e *Engine) Indicators(ctx context.Context, networkID string, live bool) (*Indicators, error) {
	out := &Indicators{NetworkID: networkID, Live: live, Max: KPIMaxVisits, Visits: []KPIVisit{}}
	if live {
		if err := e.db.Tx(ctx, func(tx *sql.Tx) error { return e.saveKPISnapshot(ctx, tx, networkID) }); err != nil {
			return nil, err
		}
	}
	// Do dia mais novo para o mais velho, até passar de KPIMaxVisits semanas
	// (a semana a mais só serve para saber a versão anterior).
	rows, err := e.db.QueryContext(ctx, `SELECT day, at, app_version, points, high, services, resolved, new_count, new_check, cov_num, cov_den
		FROM kpi_snapshots WHERE network_id = ? ORDER BY day DESC`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var days []KPIVisit // da mais nova para a mais velha
	weeks := map[string]bool{}
	for rows.Next() {
		var v KPIVisit
		if err := rows.Scan(&v.Day, &v.At, &v.Version, &v.Points, &v.High, &v.Services, &v.Resolved, &v.New, &v.NewCheck,
			&v.CovNum, &v.CovDen); err != nil {
			return nil, err
		}
		w := kpiWeekStart(v.Day)
		if !weeks[w] && len(weeks) > KPIMaxVisits {
			break
		}
		weeks[w] = true
		days = append(days, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(days)-1; i < j; i, j = i+1, j-1 {
		days[i], days[j] = days[j], days[i]
	}
	out.Visits = kpiWeeks(days, kpiWeekStart(e.kpiToday()))
	if len(out.Visits) > KPIMaxVisits {
		out.Visits = out.Visits[len(out.Visits)-KPIMaxVisits:]
	}
	return out, nil
}

// kpiWeekStart é a segunda-feira (AAAA-MM-DD) da semana do dia.
func kpiWeekStart(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return t.AddDate(0, 0, -((int(t.Weekday()) + 6) % 7)).Format(time.DateOnly)
}

// kpiWeeks junta as fotos diárias (da mais velha para a mais nova) por
// semana. Pontos, altos, serviços e cobertura são um retrato do estado: vale
// a última foto da semana. Resolvidos, novos e novos de checagem nova somam
// os dias: cada foto diária conta desde a foto anterior, então a soma é
// "desde o fim da semana anterior". Uma semana que contém a primeira foto da
// rede (resolvidos -1) fica sem resolvidos/novos, como a primeira visita do
// original. Versão nova = a versão mudou em algum dia da semana.
func kpiWeeks(days []KPIVisit, currentWeek string) []KPIVisit {
	var out []KPIVisit
	prevVer := ""
	for _, d := range days {
		w := kpiWeekStart(d.Day)
		changed := d.Version != "" && prevVer != "" && d.Version != prevVer
		if d.Version != "" {
			prevVer = d.Version
		}
		if len(out) == 0 || out[len(out)-1].WeekStart != w {
			start, _ := time.Parse(time.DateOnly, w)
			out = append(out, KPIVisit{WeekStart: w, WeekEnd: start.AddDate(0, 0, 6).Format(time.DateOnly),
				Current: w == currentWeek, Resolved: 0, New: 0})
		}
		k := &out[len(out)-1]
		k.Days++
		k.Day, k.At, k.Version = d.Day, d.At, d.Version
		k.Points, k.High, k.Services, k.CovNum, k.CovDen = d.Points, d.High, d.Services, d.CovNum, d.CovDen
		k.VersionChanged = k.VersionChanged || changed
		if d.Resolved < 0 || d.New < 0 || k.Resolved < 0 {
			k.Resolved, k.New, k.NewCheck = -1, -1, 0
			continue
		}
		k.Resolved += d.Resolved
		k.New += d.New
		k.NewCheck += d.NewCheck
	}
	return out
}

// PutKPISnapshot grava uma foto pronta (dados de demonstração do devseed).
// Version vazia = versão deste servidor.
func (e *Engine) PutKPISnapshot(ctx context.Context, networkID string, v KPIVisit) error {
	if v.Version == "" {
		v.Version = e.version
	}
	_, err := e.db.ExecContext(ctx, `INSERT OR REPLACE INTO kpi_snapshots (network_id, day, at, app_version, points, high, services,
		resolved, new_count, new_check, cov_num, cov_den) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		networkID, v.Day, v.At, v.Version, v.Points, v.High, v.Services, v.Resolved, v.New, v.NewCheck, v.CovNum, v.CovDen)
	return err
}

// KPIDay é o dia (AAAA-MM-DD) de um instante no fuso dos indicadores.
func (e *Engine) KPIDay(t time.Time) string { return t.In(e.loc).Format(time.DateOnly) }
