package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Erros de DeleteSite.
var (
	// ErrMainSite: a rede criada na instalação recebe os agentes sem convite e
	// não pode ser excluída, só arquivada.
	ErrMainSite = errors.New("a rede principal do servidor não pode ser excluída")
	// ErrSiteHasAgents: há agente pareado na rede. Ele voltaria a gravar.
	ErrSiteHasAgents = errors.New("a rede tem agente ligado")
	// ErrNameMismatch: o nome digitado não é o da rede.
	ErrNameMismatch = errors.New("o nome digitado não é o da rede")
)

// DeleteSiteResult conta o que saiu.
type DeleteSiteResult struct {
	Name    string `json:"name"`
	Routers int    `json:"routers"`
	Devices int    `json:"devices"` // sem os registros juntados em outro
	Events  int64  `json:"events"`  // linhas do histórico dos aparelhos
}

// Ids que saem junto com a rede (?1). Um registro juntado (merged_into) sai com
// o aparelho em que foi juntado, ainda que tenha ficado num roteador de outra
// rede: sozinho, ele não aparece em tela nenhuma.
const (
	delRouters = `(SELECT id FROM routers WHERE network_id = ?1)`
	delOwn     = `SELECT id FROM devices WHERE router_id IN ` + delRouters
	delDevices = `(` + delOwn + ` UNION SELECT id FROM devices WHERE merged_into IN (` + delOwn + `))`
	delAgents  = `(SELECT id FROM agents WHERE network_id = ?1)`
)

// siteDeletes apaga a rede, dos filhos para os pais. Tabela nova com dado de
// rede tem de entrar aqui: TestDeleteSiteLeavesNothing falha se sobrar id.
var siteDeletes = []string{
	`DELETE FROM findings WHERE network_id = ?1 OR device_id IN ` + delDevices,
	`DELETE FROM device_approvals WHERE network_id = ?1 OR device_id IN ` + delDevices,
	`DELETE FROM vuln_analyses WHERE network_id = ?1 OR device_id IN ` + delDevices,
	`DELETE FROM merge_rejects WHERE device_a IN ` + delDevices + ` OR device_b IN ` + delDevices,
	`DELETE FROM port_states WHERE device_id IN ` + delDevices,
	`DELETE FROM device_macs WHERE device_id IN ` + delDevices,
	`DELETE FROM device_cards WHERE device_id IN ` + delDevices,
	`DELETE FROM device_history WHERE device_id IN ` + delDevices,
	`DELETE FROM devices WHERE id IN ` + delDevices,
	// Evidência bruta: a dos agentes da rede e a das varreduras que só
	// falavam de roteadores dela.
	`DELETE FROM results WHERE agent_id IN ` + delAgents + ` OR (
		result_id IN (SELECT result_id FROM scans WHERE router_id IN ` + delRouters + `)
		AND result_id NOT IN (SELECT result_id FROM scans WHERE router_id NOT IN ` + delRouters + `))`,
	`DELETE FROM scans WHERE router_id IN ` + delRouters,
	`DELETE FROM probe_runs WHERE agent_id IN ` + delAgents,
	`DELETE FROM router_checks WHERE network_id = ?1 OR router_id IN ` + delRouters,
	`DELETE FROM mac_overlaps WHERE router_id IN ` + delRouters,
	`DELETE FROM router_sources WHERE network_id = ?1 OR router_id IN ` + delRouters,
	`DELETE FROM agent_scopes WHERE agent_id IN ` + delAgents + ` OR router_id IN ` + delRouters,
	`DELETE FROM settings WHERE instr(key, '.') > 0 AND (substr(key, instr(key, '.') + 1) = ?1
		OR substr(key, instr(key, '.') + 1) IN ` + delRouters + `)`,
	`DELETE FROM routers WHERE network_id = ?1`,
	`DELETE FROM network_events WHERE network_id = ?1`,
	`DELETE FROM isolation_tests WHERE network_id = ?1`,
	`DELETE FROM kpi_snapshots WHERE network_id = ?1`,
	`DELETE FROM guide_runs WHERE network_id = ?1`,
	`DELETE FROM baselines WHERE network_id = ?1`,
	`DELETE FROM pairing_tokens WHERE network_id = ?1`,
	`DELETE FROM scan_authorizations WHERE network_id = ?1`,
	`DELETE FROM agents WHERE network_id = ?1`,
	`DELETE FROM role_bindings WHERE network_id = ?1`,
	`DELETE FROM user_prefs WHERE key = 'events.read_until.' || ?1 OR (key = 'ui.network' AND value = ?1)`,
	// O gasto com a API continua no total do mês, sem dizer de qual aparelho.
	`UPDATE api_usage SET device_name = '', asset_id = NULL WHERE network_id = ?1`,
	`DELETE FROM networks WHERE id = ?1`,
}

// DeleteSite apaga a rede de vez, com roteadores, aparelhos, histórico,
// achados e relatórios. Só quem tem outra rede ativa pode, e só sem agente
// pareado nela. name é o nome digitado na confirmação. Ficam a auditoria e o
// valor gasto com a API.
//
// Tudo numa transação: se algo falhar, nada foi apagado.
func (e *Engine) DeleteSite(ctx context.Context, userID, networkID, name string) (DeleteSiteResult, error) {
	var out DeleteSiteResult
	if networkID == DefaultNetwork {
		return out, ErrMainSite
	}
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT name FROM networks WHERE id = ? AND id <> ?`, networkID, containersNetwork).Scan(&out.Name)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(name) != strings.TrimSpace(out.Name) {
			return ErrNameMismatch
		}
		var agents, others int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM agents WHERE network_id = ?1 AND revoked_at IS NULL),
			(SELECT COUNT(*) FROM role_bindings b JOIN networks n ON n.id = b.network_id WHERE b.user_id = ?2 AND n.archived = 0 AND n.id <> ?1),
			(SELECT COUNT(*) FROM routers WHERE network_id = ?1),
			(SELECT COUNT(*) FROM devices WHERE merged_into IS NULL AND router_id IN `+delRouters+`)`,
			networkID, userID).Scan(&agents, &others, &out.Routers, &out.Devices); err != nil {
			return err
		}
		if agents > 0 {
			return ErrSiteHasAgents
		}
		if others == 0 {
			return ErrLastSite
		}
		now := e.nowStr()
		if err := keepMergedElsewhere(ctx, tx, networkID); err != nil {
			return err
		}
		// Libera os triggers de histórico só para esta rede.
		if _, err := tx.ExecContext(ctx, `INSERT INTO deleted_networks (network_id, name, deleted_at) VALUES (?, ?, ?)`,
			networkID, out.Name, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO revoked_agents (agent_id, revoked_at)
			SELECT id, revoked_at FROM agents WHERE network_id = ?`, networkID); err != nil {
			return err
		}
		if out.Events, err = deleteNetworkRows(ctx, tx, networkID); err != nil {
			return err
		}
		return nil
	})
	return out, err
}

// deleteNetworkRows roda siteDeletes e devolve quantas linhas de histórico saíram.
func deleteNetworkRows(ctx context.Context, tx *sql.Tx, networkID string) (int64, error) {
	var events int64
	for _, q := range siteDeletes {
		res, err := tx.ExecContext(ctx, q, networkID)
		if err != nil {
			return 0, fmt.Errorf("%.60s: %w", q, err)
		}
		if strings.HasPrefix(q, `DELETE FROM device_history `) {
			if events, err = res.RowsAffected(); err != nil {
				return 0, err
			}
		}
	}
	return events, nil
}

// keepMergedElsewhere preserva o histórico de outra rede. Um registro daqui
// que foi juntado a um aparelho hoje em outra rede (o roteador do aparelho foi
// movido) faz parte da linha do tempo dele: passa para o roteador dele.
func keepMergedElsewhere(ctx context.Context, tx *sql.Tx, networkID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, k.router_id, r.network_id FROM devices d
		JOIN devices k ON k.id = d.merged_into JOIN routers r ON r.id = k.router_id
		WHERE d.router_id IN `+delRouters+` AND r.network_id <> ?1`, networkID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	type kept struct{ id, router, network string }
	var list []kept
	for rows.Next() {
		var k kept
		if err := rows.Scan(&k.id, &k.router, &k.network); err != nil {
			return err
		}
		list = append(list, k)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = rows.Close()
	for _, k := range list {
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET router_id = ? WHERE id = ?`, k.router, k.id); err != nil {
			return err
		}
		for _, t := range []string{"findings", "device_approvals", "vuln_analyses"} {
			if _, err := tx.ExecContext(ctx, `UPDATE `+t+` SET network_id = ? WHERE device_id = ?`, k.network, k.id); err != nil { //nolint:gosec // G202: nomes fixos
				return err
			}
		}
	}
	return nil
}
