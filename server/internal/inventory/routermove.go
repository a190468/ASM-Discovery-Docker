package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Marco 2, PR 3: roteador novo, roteador que substituiu outro e roteador
// movido para outro local. De que rede é um roteador desconhecido se pergunta
// junto com a autorização da varredura, antes de gravar (scanplace.go); aqui
// ficam as mudanças em roteador já cadastrado. Ao mover, os dados seguem o roteador e o local de destino
// passa a usar o agente que enxerga esse roteador (ServingAgents).

// ErrSameNetwork: o destino é o próprio local do roteador.
var ErrSameNetwork = errors.New("o roteador já está neste local")

// ErrRouterExists: o destino já tem um roteador com a mesma identificação (MAC
// do gateway ou sub-rede).
var ErrRouterExists = errors.New("o local de destino já tem um roteador com esta identificação")

// ConfirmRouter grava "É um roteador novo": o aviso some.
func (e *Engine) ConfirmRouter(ctx context.Context, networkID, routerID string) error {
	res, err := e.db.ExecContext(ctx, `UPDATE routers SET confirmed_at = COALESCE(confirmed_at, ?) WHERE id = ? AND network_id = ?`,
		e.nowStr(), routerID, networkID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRouterNotFound
	}
	return nil
}

// ReplaceResult resume a mesclagem de um roteador substituído.
type ReplaceResult struct {
	OldKey  string `json:"old_key"`
	NewKey  string `json:"new_key"`
	Merged  int    `json:"merged"`   // aparelhos do novo juntados ao mesmo aparelho do antigo (pelo MAC)
	Moved   int    `json:"moved"`    // aparelhos do novo sem par no antigo, passados ao antigo
	OldName string `json:"old_name"` // apelido ou sub-rede do antigo, para a auditoria
}

// ReplaceRouter grava "É um roteador que substituiu outro" (AdoptNetwork da
// v0.8.5): o roteador antigo passa a ser reconhecido pela chave (MAC) do novo
// e fica com o apelido, o histórico e os aparelhos dele. Os aparelhos que o
// novo já viu são juntados ao mesmo aparelho do antigo quando têm um MAC em
// comum (MergeDevices); os demais passam para o antigo. O registro do novo é
// apagado. Os dois têm de ser do mesmo local.
func (e *Engine) ReplaceRouter(ctx context.Context, networkID, newID, oldID string) (ReplaceResult, error) {
	var out ReplaceResult
	err := e.db.Tx(ctx, func(tx *sql.Tx) (err error) {
		out, err = replaceRouterTx(ctx, tx, networkID, newID, oldID, e.nowStr())
		return err
	})
	return out, err
}

func replaceRouterTx(ctx context.Context, tx *sql.Tx, networkID, newID, oldID, now string) (ReplaceResult, error) {
	var out ReplaceResult
	if newID == "" || oldID == "" || newID == oldID {
		return out, ErrConflict
	}
	err := func() error {
		var newKey, newMAC, newIP, newSubnet, newNick, newLast string
		err := tx.QueryRowContext(ctx, `SELECT router_key, COALESCE(gateway_mac,''), COALESCE(gateway_ip,''), COALESCE(subnet_cidr,''),
			COALESCE(nickname,''), COALESCE(last_scan_at,'') FROM routers WHERE id = ? AND network_id = ?`, newID, networkID).
			Scan(&newKey, &newMAC, &newIP, &newSubnet, &newNick, &newLast)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRouterNotFound
		}
		if err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT router_key, COALESCE(NULLIF(nickname,''), subnet_cidr, router_key) FROM routers
			WHERE id = ? AND network_id = ?`, oldID, networkID).Scan(&out.OldKey, &out.OldName)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRouterNotFound
		}
		if err != nil {
			return err
		}
		out.NewKey = newKey

		// Pares (aparelho do novo → aparelho do antigo com um MAC em comum).
		pairs, moved, err := pairByMAC(ctx, tx, oldID, newID)
		if err != nil {
			return err
		}
		out.Moved += moved
		for _, p := range pairs {
			if err := mergeDevicesTx(ctx, tx, p.from, p.to, nil, now); err != nil {
				return fmt.Errorf("juntar aparelho %s em %s: %w", p.from, p.to, err)
			}
			out.Merged++
		}
		for _, q := range []string{
			`UPDATE devices SET router_id = ? WHERE router_id = ?`,
			`UPDATE scans SET router_id = ? WHERE router_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, oldID, newID); err != nil {
				return err
			}
		}
		// Escopos: o do novo (mais recente) substitui o do antigo no mesmo agente e interface.
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_scopes WHERE router_id = ?
			AND agent_id || '|' || interface IN (SELECT agent_id || '|' || interface FROM agent_scopes WHERE router_id = ?)`,
			oldID, newID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE agent_scopes SET router_id = ? WHERE router_id = ?`, oldID, newID); err != nil {
			return err
		}
		// Verificação do roteador: a do novo é a do aparelho que está lá agora.
		var hasCheck int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM router_checks WHERE router_id = ?`, newID).Scan(&hasCheck); err != nil {
			return err
		}
		if hasCheck > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM router_checks WHERE router_id = ?`, oldID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE router_checks SET router_id = ? WHERE router_id = ?`, oldID, newID); err != nil {
				return err
			}
		}
		// As origens autorizadas do novo passam ao antigo.
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO router_sources (router_id, network_id)
			SELECT ?, network_id FROM router_sources WHERE router_id = ?`, oldID, newID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM router_sources WHERE router_id = ?`, newID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM routers WHERE id = ?`, newID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE routers SET router_key = ?, gateway_mac = ?, gateway_ip = ?, subnet_cidr = ?,
			nickname = COALESCE(NULLIF(nickname,''), ?), last_scan_at = MAX(COALESCE(last_scan_at,''), ?), confirmed_at = ?
			WHERE id = ?`, newKey, nullStr(newMAC), nullStr(newIP), nullStr(newSubnet), nullStr(newNick), newLast, now, oldID); err != nil {
			return err
		}
		return insertNetEvent(ctx, tx, networkID, "", oldID, now, now, NetEventRouterReplaced, out.OldKey+" → "+newKey)
	}()
	return out, err
}

// MoveRouter passa o roteador, com aparelhos, histórico, achados e
// aprovações, para outro local. As varreduras seguintes continuam chegando
// pelos agentes da origem e caem no local novo (router_sources). ErrRouterExists
// se o destino já tem um roteador com a mesma chave. Devolve o nome mostrado do roteador.
func (e *Engine) MoveRouter(ctx context.Context, fromNet, routerID, toNet string) (string, error) {
	if fromNet == toNet {
		return "", ErrSameNetwork
	}
	if toNet == containersNetwork {
		return "", ErrNotFound
	}
	now := e.nowStr()
	var name string
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(nickname,''), subnet_cidr, router_key) FROM routers WHERE id = ? AND network_id = ?`,
			routerID, fromNet).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRouterNotFound
		}
		if err != nil {
			return err
		}
		var archived int
		err = tx.QueryRowContext(ctx, `SELECT archived FROM networks WHERE id = ?`, toNet).Scan(&archived)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && archived != 0) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var same int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM routers WHERE network_id = ?
			AND router_key = (SELECT router_key FROM routers WHERE id = ?)`, toNet, routerID).Scan(&same); err != nil {
			return err
		}
		if same > 0 {
			return ErrRouterExists
		}
		// Os locais cujos agentes enxergam o roteador continuam podendo
		// alimentá-lo no destino (ensureRouter).
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO router_sources (router_id, network_id)
			SELECT s.router_id, a.network_id FROM agent_scopes s JOIN agents a ON a.id = s.agent_id WHERE s.router_id = ?`,
			routerID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM router_sources WHERE router_id = ? AND network_id = ?`, routerID, toNet); err != nil {
			return err
		}
		// network_events é só de acréscimo: os eventos antigos ficam na origem.
		devs := `SELECT id FROM devices WHERE router_id = ?`
		for _, q := range []string{
			`UPDATE findings SET network_id = ? WHERE device_id IN (` + devs + `)`,
			`UPDATE device_approvals SET network_id = ? WHERE device_id IN (` + devs + `)`,
			`UPDATE vuln_analyses SET network_id = ? WHERE device_id IN (` + devs + `)`,
			`UPDATE router_checks SET network_id = ? WHERE router_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, toNet, routerID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE routers SET network_id = ?, confirmed_at = COALESCE(confirmed_at, ?) WHERE id = ?`,
			toNet, now, routerID); err != nil {
			return err
		}
		if err := insertNetEvent(ctx, tx, fromNet, "", "", now, now, NetEventRouterMovedOut, routerID+" → "+toNet); err != nil {
			return err
		}
		return insertNetEvent(ctx, tx, toNet, "", routerID, now, now, NetEventRouterMovedIn, fromNet+" → "+routerID)
	})
	return name, err
}

// ServingAgents lista os agentes que atendem o local: os pareados nele e os
// de outro local que enxergam um roteador dele (roteador movido). "Varrer
// agora", "Sondar portas" e o estado ao vivo do local usam esta lista.
func (e *Engine) ServingAgents(ctx context.Context, networkID string) ([]AgentStatus, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, COALESCE(hostname,''), COALESCE(version,''), status,
		COALESCE(last_seen_at,''), COALESCE(offline_since,''), network_id FROM agents
		WHERE revoked_at IS NULL AND (network_id = ? OR id IN (SELECT s.agent_id FROM agent_scopes s JOIN routers r ON r.id = s.router_id
			WHERE r.network_id = ?))
		ORDER BY network_id <> ?, id`, networkID, networkID, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []AgentStatus{}
	for rows.Next() {
		var a AgentStatus
		if err := rows.Scan(&a.ID, &a.Hostname, &a.Version, &a.Status, &a.LastSeenAt, &a.OfflineSince, &a.NetworkID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentNetworks devolve os locais que o agente atende: o dele primeiro, depois
// os dos roteadores que ele enxerga. Os avisos ao vivo vão para todos.
func (e *Engine) AgentNetworks(ctx context.Context, agentID string) ([]string, error) {
	home, err := e.AgentNetwork(ctx, agentID)
	if err != nil {
		return nil, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT DISTINCT r.network_id FROM agent_scopes s JOIN routers r ON r.id = s.router_id
		WHERE s.agent_id = ? AND r.network_id <> ? ORDER BY r.network_id`, agentID, home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{home}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

type devicePair struct{ from, to string }

// pairByMAC liga cada aparelho do roteador novo ao do antigo com um MAC em
// comum. Quando o MAC é de vários aparelhos (computador e máquinas virtuais), só
// liga quem tem o mesmo nome ou o mesmo IP; os demais passam sem juntar. moved
// são os que não têm par.
func pairByMAC(ctx context.Context, tx *sql.Tx, oldID, newID string) (pairs []devicePair, moved int, err error) {
	news, err := queryDevices(ctx, tx, `d.router_id = ? ORDER BY d.first_seen_at, d.id`, newID)
	if err != nil {
		return nil, 0, err
	}
	olds, err := queryDevices(ctx, tx, `d.router_id = ? ORDER BY d.last_seen_at DESC, d.id`, oldID)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT nm.device_id, om.device_id FROM device_macs nm
		JOIN devices n ON n.id = nm.device_id AND n.router_id = ? AND n.merged_into IS NULL
		JOIN device_macs om ON om.mac = nm.mac
		JOIN devices o ON o.id = om.device_id AND o.router_id = ? AND o.merged_into IS NULL`, newID, oldID)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	common := map[devicePair]bool{}
	perNew, perOld := map[string]int{}, map[string]int{}
	for rows.Next() {
		var p devicePair
		if err := rows.Scan(&p.from, &p.to); err != nil {
			return nil, 0, err
		}
		common[p] = true
		perNew[p.from]++
		perOld[p.to]++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	used := map[string]bool{}
	for _, same := range []func(n, o *deviceRow) bool{
		func(n, o *deviceRow) bool { return perNew[n.id] == 1 && perOld[o.id] == 1 },
		func(n, o *deviceRow) bool { return normName(n.name) != "" && normName(n.name) == normName(o.name) },
		func(n, o *deviceRow) bool { return n.ip != "" && n.ip == o.ip },
	} {
		for _, n := range news {
			for _, o := range olds {
				if !used[n.id] && !used[o.id] && common[devicePair{n.id, o.id}] && same(n, o) {
					used[n.id], used[o.id] = true, true
					pairs = append(pairs, devicePair{n.id, o.id})
				}
			}
		}
	}
	// Aparelho com várias placas: cada placa virou um registro no roteador novo.
	// Todas voltam para ele, menos quando o MAC também é de uma máquina virtual.
	cards, err := cardsWhere(ctx, tx, `d.router_id = ?`, oldID)
	if err != nil {
		return nil, 0, err
	}
	perMAC := map[string]int{}
	for _, n := range news {
		perMAC[n.mac]++
	}
	for _, n := range news {
		for _, o := range olds {
			if !used[n.id] && len(cards[o.id]) > 0 && common[devicePair{n.id, o.id}] && perMAC[n.mac] == 1 && perNew[n.id] == 1 {
				used[n.id] = true
				pairs = append(pairs, devicePair{n.id, o.id})
			}
		}
	}
	return pairs, len(news) - len(pairs), nil
}
