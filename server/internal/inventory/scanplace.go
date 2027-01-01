package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// "Que rede é esta?" (decisão do André, 2027-01-01): um roteador desconhecido
// não entra na rede do agente. Quem autoriza a varredura diz, na mesma janela,
// se é outro lugar (rede separada) ou uma rede já cadastrada, com um roteador a
// mais ou no lugar de um trocado. O roteador é criado na resposta, antes de
// qualquer aparelho. O ASM só sugere a rede que já tem o mesmo roteador
// (KnownNetworks); nunca junta sozinho, porque a chave pode se repetir.

// ErrPlaceRequired: falta dizer de que rede é o roteador novo.
var ErrPlaceRequired = errors.New("falta dizer de que rede é este roteador")

// ScanPlace é a resposta: NewName cria uma rede; NetworkID usa uma existente,
// com ReplacesID quando o roteador entrou no lugar de outro dela.
type ScanPlace struct {
	NewName    string
	NetworkID  string
	ReplacesID string
}

// askPlace (z = scan_authorizations): o local do agente já alimenta algum
// roteador, e este ainda não é nenhum deles. No local vazio, o primeiro
// roteador é dele e não há o que perguntar.
const askPlace = `(NOT EXISTS (SELECT 1 FROM routers r WHERE r.router_key = z.router_key AND (r.network_id = z.network_id
		OR EXISTS (SELECT 1 FROM router_sources o WHERE o.router_id = r.id AND o.network_id = z.network_id)))
	AND (EXISTS (SELECT 1 FROM routers r WHERE r.network_id = z.network_id)
		OR EXISTS (SELECT 1 FROM router_sources o WHERE o.network_id = z.network_id)))`

// NetworkRef é uma rede citada pelo nome.
type NetworkRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// KnownNetworks lista as redes que o usuário administra e que já têm o roteador
// key, sem ser alimentadas pelos agentes de home: a rede importada ou de outro
// agente. Só vale para chave de MAC; a sub-rede sozinha não identifica nada.
func (e *Engine) KnownNetworks(ctx context.Context, userID, home, key string) ([]NetworkRef, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT n.id, n.name FROM networks n JOIN role_bindings b ON b.network_id = n.id AND b.user_id = ? AND b.role = 'admin'
		WHERE n.archived = 0 AND n.id <> ? AND n.id IN (SELECT network_id FROM routers WHERE router_key = ? AND gateway_mac IS NOT NULL)
		ORDER BY n.name COLLATE NOCASE, n.id`, userID, home, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NetworkRef
	for rows.Next() {
		var n NetworkRef
		if err := rows.Scan(&n.ID, &n.Name); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// FedKeys devolve as chaves dos roteadores do local networkID que os agentes do
// local home alimentam.
func (e *Engine) FedKeys(ctx context.Context, networkID, home string) (map[string]bool, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT r.router_key FROM routers r WHERE r.network_id = ?1 AND (?1 = ?2
		OR EXISTS (SELECT 1 FROM router_sources o WHERE o.router_id = r.id AND o.network_id = ?2))`, networkID, home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

// placer coloca os roteadores de uma resposta; vários de uma vez vão para a
// mesma rede.
type placer struct {
	e    *Engine
	home string // local do agente
	d    ScanDecision
	now  string
	dest string // local em que os novos ficaram
}

func (p *placer) place(ctx context.Context, tx *sql.Tx, key string) error {
	id, _, err := findRouter(ctx, tx, p.home, key)
	if err != nil || id != "" {
		return err
	}
	var ask bool
	n := newRouter{key: key, confirmed: true}
	var iface string
	var vlan sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT `+askPlace+`, COALESCE(z.gateway_mac,''), COALESCE(z.gateway_ip,''), COALESCE(z.subnet_cidr,''),
		COALESCE(z.agent_id,''), COALESCE(z.interface,''), z.vlan_id FROM scan_authorizations z WHERE z.network_id = ? AND z.router_key = ?`,
		p.home, key).Scan(&ask, &n.mac, &n.ip, &n.subnet, &n.agentID, &iface, &vlan); err != nil {
		return err
	}
	if p.dest == "" {
		if err := p.choose(ctx, tx, ask); err != nil {
			return err
		}
	}
	n.network = p.dest

	err = tx.QueryRowContext(ctx, `SELECT id FROM routers WHERE network_id = ? AND router_key = ?`, n.network, key).Scan(&id)
	switch {
	case err == nil:
		// A rede já tem este roteador: a varredura continua o histórico dele.
		if p.replaces() != "" {
			return ErrRouterExists
		}
	case errors.Is(err, sql.ErrNoRows):
		if id, err = insertRouter(ctx, tx, n, p.now, p.now); err != nil {
			return err
		}
	default:
		return err
	}
	if n.network != p.home {
		if err := linkRouter(ctx, tx, id, p.home); err != nil {
			return err
		}
	}
	// O agente já atende a rede, antes mesmo da primeira varredura.
	if n.agentID != "" && iface != "" {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO agent_scopes (agent_id, router_id, interface, subnet_cidr, vlan_id) VALUES (?, ?, ?, ?, ?)`,
			n.agentID, id, iface, n.subnet, vlan); err != nil {
			return err
		}
	}
	if old := p.replaces(); old != "" {
		return p.replace(ctx, tx, id, old)
	}
	if n.network != p.home {
		return p.audit(ctx, tx, "router.moved", "router", id, map[string]any{"from": p.home, "to": n.network, "router_key": key})
	}
	return nil
}

func (p *placer) replaces() string {
	if p.d.Place == nil {
		return ""
	}
	return p.d.Place.ReplacesID
}

// choose define a rede de destino.
func (p *placer) choose(ctx context.Context, tx *sql.Tx, ask bool) error {
	pl := p.d.Place
	switch {
	case pl == nil && ask:
		return ErrPlaceRequired
	case pl == nil:
		p.dest = p.home
		return nil
	case pl.NewName != "":
		id, err := createNetworkTx(ctx, tx, pl.NewName, p.now)
		if err != nil {
			return err
		}
		// Quem respondeu continua vendo a rede, com o papel que tem na do agente.
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO role_bindings (user_id, network_id, role, granted_at)
			SELECT user_id, ?, role, ? FROM role_bindings WHERE network_id = ? AND user_id = ?`, id, p.now, p.home, p.d.UserID); err != nil {
			return err
		}
		p.dest = id
		return p.audit(ctx, tx, "network.created", "network", id, map[string]any{"name": pl.NewName})
	}
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM networks WHERE id = ? AND archived = 0 AND id <> ?)`,
		pl.NetworkID, containersNetwork).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	p.dest = pl.NetworkID
	return nil
}

// replace põe o roteador novo no lugar do antigo. A autorização do antigo sai:
// se ele reaparecer, o ASM pergunta de novo.
func (p *placer) replace(ctx context.Context, tx *sql.Tx, newID, oldID string) error {
	res, err := replaceRouterTx(ctx, tx, p.dest, newID, oldID, p.now)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scan_authorizations WHERE network_id = ? AND router_key = ?`, p.home, res.OldKey); err != nil {
		return err
	}
	return p.audit(ctx, tx, "router.replaced", "router", oldID, map[string]any{"old_key": res.OldKey, "new_key": res.NewKey})
}

func (p *placer) audit(ctx context.Context, tx *sql.Tx, action, typ, id string, detail map[string]any) error {
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor_user_id, network_id, action, target_type, target_id, source_ip, detail_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, p.now, nullStr(p.d.UserID), p.dest, action, typ, id, nullStr(p.d.SourceIP), string(raw))
	return err
}
