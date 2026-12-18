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
// O servidor guarda uma foto por dia (kpi_snapshots) e devolve as últimas
// visitas; cores, veredito e textos são montados na web, como nos riscos.

// KPIMaxVisits é quantas visitas o painel mostra (kMaxVisits do original).
const KPIMaxVisits = 5

// KPIServiceRules são as checagens que contam como "serviço de risco exposto"
// (KpiServiceList). router_remote ainda não existe aqui; fica para quando
// vier, sem mudar a conta.
var KPIServiceRules = []string{RuleTelnet, RuleFTP, RuleADB, RuleSMB1, RuleSNMPPublic, RuleUPnPIGD, RuleUPnPMap, "router_remote"}

// KPIVisit é uma visita (dia com foto) da rede. -1 = sem dado.
type KPIVisit struct {
	Day            string `json:"day"` // AAAA-MM-DD no fuso do servidor
	At             string `json:"at"`
	Version        string `json:"version"`
	VersionChanged bool   `json:"version_changed"`
	Today          bool   `json:"today"`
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

// Indicators devolve as últimas visitas da rede. live = a rede tem agente
// conectado agora (quem sabe é o hub): a foto de hoje é gravada antes. Sem
// agente, só leitura: gravar criaria uma visita que não aconteceu.
func (e *Engine) Indicators(ctx context.Context, networkID string, live bool) (*Indicators, error) {
	out := &Indicators{NetworkID: networkID, Live: live, Max: KPIMaxVisits, Visits: []KPIVisit{}}
	if live {
		if err := e.db.Tx(ctx, func(tx *sql.Tx) error { return e.saveKPISnapshot(ctx, tx, networkID) }); err != nil {
			return nil, err
		}
	}
	rows, err := e.db.QueryContext(ctx, `SELECT day, at, app_version, points, high, services, resolved, new_count, new_check, cov_num, cov_den
		FROM kpi_snapshots WHERE network_id = ? ORDER BY day DESC LIMIT ?`, networkID, KPIMaxVisits)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v KPIVisit
		if err := rows.Scan(&v.Day, &v.At, &v.Version, &v.Points, &v.High, &v.Services, &v.Resolved, &v.New, &v.NewCheck,
			&v.CovNum, &v.CovDen); err != nil {
			return nil, err
		}
		out.Visits = append([]KPIVisit{v}, out.Visits...)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	today, prevVer := e.kpiToday(), ""
	for i := range out.Visits {
		v := &out.Visits[i]
		v.Today = v.Day == today
		v.VersionChanged = v.Version != "" && prevVer != "" && v.Version != prevVer
		if v.Version != "" {
			prevVer = v.Version
		}
	}
	return out, nil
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
