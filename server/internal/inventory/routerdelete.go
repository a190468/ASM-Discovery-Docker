package inventory

import (
	"context"
	"database/sql"
	"errors"

	"github.com/a190468/asm-discovery-docker/proto"
)

// ErrRouterInUse: um agente viu este roteador na última varredura dele. A faixa
// voltaria na varredura seguinte, sem o histórico.
var ErrRouterInUse = errors.New("um agente ainda enxerga este roteador")

// routerInUse: o roteador r está na última varredura de um agente não removido.
const routerInUse = `EXISTS (SELECT 1 FROM agent_scopes s JOIN agents a ON a.id = s.agent_id WHERE s.router_id = r.id AND a.revoked_at IS NULL
	AND s.last_scan_at IS (SELECT MAX(m.last_scan_at) FROM agent_scopes m WHERE m.agent_id = a.id))`

// DeleteRouter remove uma faixa da rede ("Remover esta faixa"): o roteador com
// os aparelhos, o histórico e os achados dele. O resto da rede não muda. Os
// indicadores e relatórios já gravados são da rede inteira e ficam como estão.
func (e *Engine) DeleteRouter(ctx context.Context, networkID, routerID string) (DeleteSiteResult, error) {
	var out DeleteSiteResult
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		var inUse bool
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(r.nickname,''), r.subnet_cidr, r.router_key), `+routerInUse+`
			FROM routers r WHERE r.id = ? AND r.network_id = ?`, routerID, networkID).Scan(&out.Name, &inUse)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRouterNotFound
		}
		if err != nil {
			return err
		}
		if inUse {
			return ErrRouterInUse
		}
		out.Routers = 1
		out.Devices, out.Events, err = deleteRouterTx(ctx, tx, networkID, routerID, e.nowStr())
		return err
	})
	return out, err
}

// deleteRouterTx passa o roteador para uma rede temporária e apaga essa rede:
// assim a faixa sai pelo mesmo caminho de Excluir rede (siteDeletes), e a
// exceção dos triggers de histórico vale só para ela. Devolve quantos
// aparelhos e quantas linhas de histórico saíram.
func deleteRouterTx(ctx context.Context, tx *sql.Tx, networkID, routerID, now string) (devices int, events int64, err error) {
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE router_id = ? AND merged_into IS NULL`, routerID).Scan(&devices); err != nil {
		return 0, 0, err
	}
	temp := proto.NewID("net")
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO networks (id, name, created_at) VALUES (?, '', ?)`, []any{temp, now}},
		{`UPDATE routers SET network_id = ? WHERE id = ?`, []any{temp, routerID}},
		{`INSERT INTO deleted_networks (network_id, name, deleted_at) VALUES (?, '', ?)`, []any{temp, now}},
	} {
		if _, err = tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return 0, 0, err
		}
	}
	if err = keepMergedElsewhere(ctx, tx, temp); err != nil {
		return 0, 0, err
	}
	if events, err = deleteNetworkRows(ctx, tx, temp); err != nil {
		return 0, 0, err
	}
	// A rede temporária nunca apareceu para ninguém: não fica na lista das excluídas.
	if _, err = tx.ExecContext(ctx, `DELETE FROM deleted_networks WHERE network_id = ?`, temp); err != nil {
		return 0, 0, err
	}
	// Sobrou um roteador só: não há mais o que perguntar em "Roteador novo".
	_, err = tx.ExecContext(ctx, `UPDATE routers SET confirmed_at = ?1 WHERE network_id = ?2 AND confirmed_at IS NULL
		AND (SELECT COUNT(*) FROM routers WHERE network_id = ?2) = 1`, now, networkID)
	return devices, events, err
}
