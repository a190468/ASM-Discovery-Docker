package inventory

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Rede criada pela migration 0004 para as pontes de container do host do
// agente: não é local de cliente, não aparece em Gerenciar locais.
const containersNetwork = "net_containers"

// SiteColors é o número de cores do quadrado com a inicial do local (mesma
// paleta de 7 cores da v0.8.5, aplicada na interface).
const SiteColors = 7

// Site é um local (rede de cliente) como Gerenciar locais e o seletor mostram.
type Site struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Contact  string `json:"contact"`
	Address  string `json:"address"`
	Notes    string `json:"notes"`
	Archived bool   `json:"archived"`
	// Color: índice 0..6 na paleta, pela ordem de criação (como a v0.8.5).
	Color int `json:"color"`
	// Role: papel do usuário no local (admin, technician, viewer).
	Role         string `json:"role"`
	Routers      int    `json:"routers"`
	Devices      int    `json:"devices"`
	LastScanAt   string `json:"last_scan_at,omitempty"`
	Agents       int    `json:"agents"`
	AgentsOnline int    `json:"agents_online"`
	// AgentHere: um agente online está nesta rede agora (última varredura dele).
	AgentHere bool `json:"agent_here,omitempty"`
	// DeleteBlock: por que Excluir rede não vale para este local ("main", a
	// rede da instalação; "agents", tem agente pareado; "" = pode).
	DeleteBlock string `json:"delete_block,omitempty"`
}

// SiteRouter é um roteador do local (lista de Gerenciar locais).
type SiteRouter struct {
	ID         string `json:"id"`
	Nickname   string `json:"nickname,omitempty"`
	Subnet     string `json:"subnet,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	Devices    int    `json:"devices"`
	LastScanAt string `json:"last_scan_at,omitempty"`
	// Pending: roteador novo ainda não confirmado pelo admin (aviso "Roteador novo").
	Pending bool `json:"pending,omitempty"`
	// InUse: um agente viu o roteador na última varredura; a faixa não pode ser
	// removida, porque voltaria.
	InUse bool `json:"in_use,omitempty"`
	// Vendor: fabricante do aparelho que é o gateway deste roteador.
	Vendor    string `json:"vendor,omitempty"`
	CreatedAt string `json:"created_at"`
	// Scopes: por onde os agentes enxergam este roteador (interface e VLAN do host).
	Scopes []RouterScope `json:"scopes"`
}

// RouterScope é uma interface de agente que cobre o roteador (AGENT_SCOPES).
type RouterScope struct {
	AgentID    string `json:"agent_id"`
	Hostname   string `json:"hostname,omitempty"`
	Interface  string `json:"interface"`
	VLANID     int    `json:"vlan_id,omitempty"`
	LastScanAt string `json:"last_scan_at,omitempty"`
}

// SiteDetails são os campos da ficha do local.
type SiteDetails struct {
	Name    string `json:"name"`
	Contact string `json:"contact"`
	Address string `json:"address"`
	Notes   string `json:"notes"`
}

// servingAgent: o agente a atende o local n (pareado nele ou enxerga um
// roteador dele), como em ServingAgents.
const servingAgent = `(a.network_id = n.id OR a.id IN (SELECT s.agent_id FROM agent_scopes s JOIN routers r2 ON r2.id = s.router_id
	WHERE r2.network_id = n.id))`

// agentHere: o agente a viu um roteador do local n na última varredura dele, ou
// está pareado em n e ainda não varreu. Diferente de servingAgent, não vale para
// uma rede onde o computador do agente já esteve e não está mais.
const agentHere = `(EXISTS (SELECT 1 FROM agent_scopes s JOIN routers r3 ON r3.id = s.router_id WHERE s.agent_id = a.id AND r3.network_id = n.id
		AND s.last_scan_at IS (SELECT MAX(m.last_scan_at) FROM agent_scopes m WHERE m.agent_id = a.id))
	OR (a.network_id = n.id AND NOT EXISTS (SELECT 1 FROM agent_scopes s WHERE s.agent_id = a.id)))`

// ErrLastSite: arquivar deixaria o usuário sem nenhum local ativo.
var ErrLastSite = errors.New("último local ativo")

// Sites lista os locais em que o usuário tem papel, arquivados inclusive
// (ativos primeiro, depois por nome).
func (e *Engine) Sites(ctx context.Context, userID string) ([]Site, error) {
	rows, err := e.db.QueryContext(ctx, `
		WITH ordered AS (SELECT id, (ROW_NUMBER() OVER (ORDER BY created_at, id) - 1) % ? AS color FROM networks)
		SELECT n.id, n.name, COALESCE(n.contact,''), COALESCE(n.address,''), COALESCE(n.notes,''), n.archived, o.color, b.role,
			(SELECT COUNT(*) FROM routers r WHERE r.network_id = n.id),
			(SELECT COUNT(*) FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = n.id AND d.merged_into IS NULL),
			COALESCE((SELECT MAX(r.last_scan_at) FROM routers r WHERE r.network_id = n.id), ''),
			(SELECT COUNT(*) FROM agents a WHERE a.revoked_at IS NULL AND `+servingAgent+`),
			(SELECT COUNT(*) FROM agents a WHERE a.revoked_at IS NULL AND a.status = 'online' AND `+servingAgent+`),
			EXISTS (SELECT 1 FROM agents a WHERE a.revoked_at IS NULL AND a.status = 'online' AND `+agentHere+`),
			CASE WHEN n.id = ? THEN 'main' WHEN EXISTS (SELECT 1 FROM agents a WHERE a.network_id = n.id AND a.revoked_at IS NULL) THEN 'agents' ELSE '' END
		FROM networks n
		JOIN role_bindings b ON b.network_id = n.id AND b.user_id = ?
		JOIN ordered o ON o.id = n.id
		WHERE n.id <> ?
		ORDER BY n.archived, n.name COLLATE NOCASE, n.id`, SiteColors, DefaultNetwork, userID, containersNetwork)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Site{}
	for rows.Next() {
		var s Site
		if err := rows.Scan(&s.ID, &s.Name, &s.Contact, &s.Address, &s.Notes, &s.Archived, &s.Color, &s.Role,
			&s.Routers, &s.Devices, &s.LastScanAt, &s.Agents, &s.AgentsOnline, &s.AgentHere, &s.DeleteBlock); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SiteRole devolve o papel do usuário no local, arquivado ou não ("" = sem
// papel ou local inexistente). Serve às rotas de Gerenciar locais, que valem
// também para locais arquivados (o RBAC da sessão só carrega os ativos).
func (e *Engine) SiteRole(ctx context.Context, userID, networkID string) (string, error) {
	if networkID == containersNetwork {
		return "", nil
	}
	var role string
	err := e.db.QueryRowContext(ctx, `SELECT role FROM role_bindings WHERE user_id = ? AND network_id = ?`, userID, networkID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// CreateSite cria um local e dá papel admin nele a todos os owners (o owner
// tem admin em todas as redes, ARCHITECTURE.md §6.3). Devolve o id.
func (e *Engine) CreateSite(ctx context.Context, name string) (string, error) {
	var id string
	err := e.db.Tx(ctx, func(tx *sql.Tx) (err error) {
		id, err = createNetworkTx(ctx, tx, name, e.nowStr())
		return err
	})
	return id, err
}

func createNetworkTx(ctx context.Context, tx *sql.Tx, name, now string) (string, error) {
	id := proto.NewID("net")
	if _, err := tx.ExecContext(ctx, `INSERT INTO networks (id, name, created_at) VALUES (?, ?, ?)`, id, name, now); err != nil {
		return "", err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
		SELECT id, ?, 'admin', ? FROM users WHERE is_owner = 1`, id, now)
	return id, err
}

// UpdateSite grava a ficha do local. Devolve a ficha anterior.
func (e *Engine) UpdateSite(ctx context.Context, networkID string, d SiteDetails) (SiteDetails, error) {
	var old SiteDetails
	err := e.db.QueryRowContext(ctx, `SELECT name, COALESCE(contact,''), COALESCE(address,''), COALESCE(notes,'') FROM networks WHERE id = ?`,
		networkID).Scan(&old.Name, &old.Contact, &old.Address, &old.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		return old, ErrNotFound
	}
	if err != nil {
		return old, err
	}
	_, err = e.db.ExecContext(ctx, `UPDATE networks SET name = ?, contact = ?, address = ?, notes = ? WHERE id = ?`,
		d.Name, nullStr(d.Contact), nullStr(d.Address), nullStr(d.Notes), networkID)
	return old, err
}

// ArchiveSite arquiva ou desarquiva o local. Nada é apagado: o local some do
// seletor e das telas, e volta igual ao desarquivar. Não deixa o usuário sem
// nenhum local ativo (ErrLastSite).
func (e *Engine) ArchiveSite(ctx context.Context, userID, networkID string, archived bool) error {
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		if archived {
			var others int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM role_bindings b JOIN networks n ON n.id = b.network_id
				WHERE b.user_id = ? AND n.archived = 0 AND n.id <> ?`, userID, networkID).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return ErrLastSite
			}
		}
		v := 0
		if archived {
			v = 1
		}
		res, err := tx.ExecContext(ctx, `UPDATE networks SET archived = ? WHERE id = ?`, v, networkID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SiteRouters lista os roteadores do local, do mais recente para o mais antigo.
func (e *Engine) SiteRouters(ctx context.Context, networkID string) ([]SiteRouter, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT r.id, COALESCE(r.nickname,''), COALESCE(r.subnet_cidr,''), COALESCE(r.gateway_mac,''),
			COALESCE(r.gateway_ip,''),
			(SELECT COUNT(*) FROM devices d WHERE d.router_id = r.id AND d.merged_into IS NULL), COALESCE(r.last_scan_at,''),
			r.confirmed_at IS NULL, `+routerInUse+`,
			COALESCE((SELECT d.vendor FROM devices d WHERE d.router_id = r.id AND d.merged_into IS NULL AND d.is_gateway = 1
				ORDER BY d.last_seen_at DESC LIMIT 1), ''), r.created_at
		FROM routers r WHERE r.network_id = ? ORDER BY COALESCE(r.last_scan_at, r.created_at) DESC, r.id`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []SiteRouter{}
	for rows.Next() {
		var r SiteRouter
		if err := rows.Scan(&r.ID, &r.Nickname, &r.Subnet, &r.GatewayMAC, &r.GatewayIP, &r.Devices, &r.LastScanAt, &r.Pending, &r.InUse, &r.Vendor, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Scopes = []RouterScope{}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	srows, err := e.db.QueryContext(ctx, `SELECT s.router_id, s.agent_id, COALESCE(a.hostname,''), s.interface, COALESCE(s.vlan_id, 0),
			COALESCE(s.last_scan_at,'')
		FROM agent_scopes s JOIN routers r ON r.id = s.router_id LEFT JOIN agents a ON a.id = s.agent_id
		WHERE r.network_id = ? AND (a.revoked_at IS NULL) ORDER BY s.last_scan_at DESC, s.interface`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = srows.Close() }()
	for srows.Next() {
		var rid string
		var sc RouterScope
		if err := srows.Scan(&rid, &sc.AgentID, &sc.Hostname, &sc.Interface, &sc.VLANID, &sc.LastScanAt); err != nil {
			return nil, err
		}
		for i := range out {
			if out[i].ID == rid {
				out[i].Scopes = append(out[i].Scopes, sc)
			}
		}
	}
	return out, srows.Err()
}

// SetRouterNickname dá um apelido ao roteador do local ("Loja Centro").
// Vazio volta a mostrar a sub-rede. Devolve o apelido anterior.
func (e *Engine) SetRouterNickname(ctx context.Context, networkID, routerID, nickname string) (string, error) {
	var old sql.NullString
	err := e.db.QueryRowContext(ctx, `SELECT nickname FROM routers WHERE id = ? AND network_id = ?`, routerID, networkID).Scan(&old)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrRouterNotFound
	}
	if err != nil {
		return "", err
	}
	_, err = e.db.ExecContext(ctx, `UPDATE routers SET nickname = ? WHERE id = ?`, nullStr(strings.TrimSpace(nickname)), routerID)
	return old.String, err
}
