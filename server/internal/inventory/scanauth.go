package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Autorização da varredura (ARCHITECTURE.md §6.3): nenhuma rede é varrida antes
// de alguém declarar, na interface, quem autorizou. O agente reconhece a rede
// pelo MAC do gateway e avisa no HEARTBEAT; a rede sem resposta fica pending e
// a lista das liberadas vai na POLICY assinada. A chave é (local do agente,
// router_key).

// Estados de scan_authorizations.
const (
	AuthPending    = "pending"
	AuthAuthorized = "authorized"
	AuthDenied     = "denied"
	// AuthLegacy: já era varrida antes de o ASM perguntar. Continua liberada,
	// sem registro de quem autorizou, até alguém responder.
	AuthLegacy = "legacy"
)

// Formas de autorização.
const (
	BasisOwn     = "own"     // a rede é de quem responde
	BasisWritten = "written" // por escrito
	BasisVerbal  = "verbal"
)

// ValidBasis diz se b é uma forma conhecida.
func ValidBasis(b string) bool { return b == BasisOwn || b == BasisWritten || b == BasisVerbal }

// ScanAuthorization é a autorização de uma rede.
type ScanAuthorization struct {
	// NetworkID é o local do agente, onde a resposta é gravada.
	NetworkID  string `json:"network_id"`
	Key        string `json:"key"`
	Status     string `json:"status"`
	Subnet     string `json:"subnet,omitempty"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Interface  string `json:"interface,omitempty"`
	VLANID     int    `json:"vlan_id,omitempty"`
	AgentID    string `json:"agent_id,omitempty"`
	AgentName  string `json:"agent_name,omitempty"`
	Basis      string `json:"basis,omitempty"`
	// AuthorizedBy é quem autorizou; DecidedBy, o usuário que registrou.
	AuthorizedBy string `json:"authorized_by,omitempty"`
	Reference    string `json:"reference,omitempty"`
	AIAllowed    *bool  `json:"ai_allowed"`
	CreatedAt    string `json:"created_at"`
	DecidedAt    string `json:"decided_at,omitempty"`
	DecidedBy    string `json:"decided_by,omitempty"`
	// AskPlace: falta dizer de que rede é este roteador (ScanPlace).
	AskPlace bool `json:"ask_place,omitempty"`
}

// ScanAuthorizations lista as redes do local, as pendentes primeiro.
func (e *Engine) ScanAuthorizations(ctx context.Context, networkID string) ([]ScanAuthorization, error) {
	return e.scanAuths(ctx, `z.network_id = ?`, networkID)
}

// ShownScanAuthorizations é a lista que o usuário vê no local: as dos agentes
// dele, as dos roteadores dele varridos por agente de outro local e, se o
// usuário tem papel no local desse agente, as que esperam resposta lá. Assim a
// pergunta aparece também com a rede visitada na tela.
func (e *Engine) ShownScanAuthorizations(ctx context.Context, userID, networkID string) ([]ScanAuthorization, error) {
	return e.scanAuths(ctx, `z.network_id = ?1
		OR EXISTS (SELECT 1 FROM routers r JOIN router_sources o ON o.router_id = r.id AND o.network_id = z.network_id
			WHERE r.network_id = ?1 AND r.router_key = z.router_key)
		OR (z.status = 'pending' AND z.network_id IN (SELECT b.network_id FROM role_bindings b WHERE b.user_id = ?2)
			AND z.network_id IN (SELECT o.network_id FROM router_sources o JOIN routers r ON r.id = o.router_id WHERE r.network_id = ?1))`,
		networkID, userID)
}

func (e *Engine) scanAuths(ctx context.Context, where string, args ...any) ([]ScanAuthorization, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT z.network_id, `+askPlace+`, z.router_key, z.status, COALESCE(z.subnet_cidr,''), COALESCE(z.gateway_ip,''),
		COALESCE(z.gateway_mac,''), COALESCE(z.interface,''), COALESCE(z.vlan_id,0), COALESCE(z.agent_id,''), COALESCE(a.hostname,''),
		COALESCE(z.basis,''), COALESCE(z.authorized_by,''), COALESCE(z.reference,''), z.ai_allowed, z.created_at,
		COALESCE(z.decided_at,''), COALESCE(z.decided_by,'')
		FROM scan_authorizations z LEFT JOIN agents a ON a.id = z.agent_id WHERE `+where+`
		ORDER BY z.status <> 'pending', z.created_at, z.router_key`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ScanAuthorization{}
	for rows.Next() {
		var s ScanAuthorization
		var aiOK sql.NullBool
		if err := rows.Scan(&s.NetworkID, &s.AskPlace, &s.Key, &s.Status, &s.Subnet, &s.GatewayIP, &s.GatewayMAC, &s.Interface, &s.VLANID, &s.AgentID, &s.AgentName,
			&s.Basis, &s.AuthorizedBy, &s.Reference, &aiOK, &s.CreatedAt, &s.DecidedAt, &s.DecidedBy); err != nil {
			return nil, err
		}
		if aiOK.Valid {
			s.AIAllowed = &aiOK.Bool
		}
		if e.vendors != nil && s.GatewayMAC != "" {
			s.Vendor = e.vendors.Lookup(s.GatewayMAC)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// AllowedScanKeys devolve as redes que os agentes do local podem varrer.
func (e *Engine) AllowedScanKeys(ctx context.Context, networkID string) ([]string, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT router_key FROM scan_authorizations
		WHERE network_id = ? AND status IN ('authorized','legacy') ORDER BY router_key`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// NetworksSeen guarda como pendentes as redes do agente que ainda não têm
// resposta. created diz se alguma é nova.
func (e *Engine) NetworksSeen(ctx context.Context, agentID string, nets []proto.LocalNetwork) (created bool, err error) {
	err = e.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, n := range nets {
			if n.Key == "" || proto.IsVirtualInterface(n.Interface) {
				continue
			}
			isNew, err := e.pendingAuth(ctx, tx, agentID, n)
			if err != nil {
				return err
			}
			created = created || isNew
		}
		return nil
	})
	return created, err
}

func (e *Engine) pendingAuth(ctx context.Context, tx *sql.Tx, agentID string, n proto.LocalNetwork) (bool, error) {
	var vlan any
	if n.VLANID > 0 {
		vlan = n.VLANID
	}
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO scan_authorizations
		(network_id, router_key, status, subnet_cidr, gateway_ip, gateway_mac, interface, vlan_id, agent_id, created_at)
		SELECT network_id, ?, 'pending', ?, ?, ?, ?, ?, id, ? FROM agents WHERE id = ? AND revoked_at IS NULL`,
		n.Key, nullStr(n.Subnet), nullStr(n.GatewayIP), nullStr(n.GatewayMAC), nullStr(n.Interface), vlan, e.nowStr(), agentID)
	if err != nil {
		return false, err
	}
	c, err := res.RowsAffected()
	return c > 0, err
}

// ScanDecision é a resposta do técnico para uma ou mais redes do local.
type ScanDecision struct {
	Keys         []string
	Allow        bool
	Basis        string
	AuthorizedBy string
	Reference    string
	AIAllowed    bool
	// Place diz de que rede são os roteadores ainda desconhecidos.
	Place *ScanPlace

	UserID, Username, SourceIP string
}

// DecideScan grava a resposta e a entrada na auditoria na mesma transação: não
// há rede liberada sem registro. ErrNotFound se alguma chave não é do local.
// Devolve o local em que ficaram os roteadores novos ("" = nenhum novo).
func (e *Engine) DecideScan(ctx context.Context, networkID string, d ScanDecision) (string, error) {
	var placed string
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		now := e.nowStr()
		p := placer{e: e, home: networkID, d: d, now: now}
		for _, key := range d.Keys {
			var before, subnet string
			err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(subnet_cidr,'') FROM scan_authorizations WHERE network_id = ? AND router_key = ?`,
				networkID, key).Scan(&before, &subnet)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			action := "scan.denied"
			detail := map[string]any{"router_key": key, "subnet": subnet, "before": before}
			if d.Allow {
				action = "scan.authorized"
				if err := p.place(ctx, tx, key); err != nil {
					return err
				}
				detail["basis"], detail["authorized_by"], detail["reference"], detail["ai_allowed"] = d.Basis, d.AuthorizedBy, d.Reference, d.AIAllowed
				_, err = tx.ExecContext(ctx, `UPDATE scan_authorizations SET status = 'authorized', basis = ?, authorized_by = ?, reference = ?,
					ai_allowed = ?, decided_at = ?, decided_by = ?, actor_user_id = ? WHERE network_id = ? AND router_key = ?`,
					d.Basis, d.AuthorizedBy, nullStr(d.Reference), b2i(d.AIAllowed), now, d.Username, nullStr(d.UserID), networkID, key)
			} else {
				// Quem tinha autorizado continua na auditoria.
				_, err = tx.ExecContext(ctx, `UPDATE scan_authorizations SET status = 'denied', basis = NULL, authorized_by = NULL, reference = NULL,
					ai_allowed = NULL, decided_at = ?, decided_by = ?, actor_user_id = ? WHERE network_id = ? AND router_key = ?`,
					now, d.Username, nullStr(d.UserID), networkID, key)
			}
			if err != nil {
				return err
			}
			raw, err := json.Marshal(detail)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor_user_id, network_id, action, target_type, target_id, source_ip, detail_json)
				VALUES (?, ?, ?, ?, 'scan_network', ?, ?, ?)`, now, nullStr(d.UserID), networkID, action, key, nullStr(d.SourceIP), string(raw)); err != nil {
				return err
			}
		}
		placed = p.dest
		return nil
	})
	return placed, err
}

// AIAllowed diz se os dados do aparelho podem ir à Anthropic: não, se quem
// autorizou a varredura da rede dele não autorizou o envio, ou se a varredura
// foi negada. Rede legacy ou importada, sem resposta, segue como antes.
func (e *Engine) AIAllowed(ctx context.Context, deviceID string) (bool, error) {
	var n int
	err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices d JOIN routers r ON r.id = d.router_id
		JOIN scan_authorizations z ON z.router_key = r.router_key AND (z.network_id = r.network_id
			OR z.network_id IN (SELECT network_id FROM router_sources WHERE router_id = r.id))
		WHERE d.id = ? AND (z.status = 'denied' OR z.ai_allowed = 0)`, deviceID).Scan(&n)
	return n == 0, err
}

// dropUnauthorized tira da varredura de um agente antigo, que não confere a
// autorização, as redes que ninguém liberou: viram pendentes e nada delas é
// guardado, nem a evidência bruta. Varredura feita antes de a autorização ser
// retirada ainda vale (chegou do buffer).
func (e *Engine) dropUnauthorized(ctx context.Context, tx *sql.Tx, agentID, resultID string, observedAt time.Time, sr *proto.ScanResult) error {
	if !e.requireScanAuth || sr.AuthChecked {
		return nil
	}
	total := len(sr.Scopes)
	kept := []proto.ScanScope{}
	for _, sc := range sr.Scopes {
		if proto.IsVirtualInterface(sc.Interface) {
			continue
		}
		n := proto.LocalNetwork{Key: proto.NetworkKey(sc.GatewayMAC, sc.Subnet), Interface: sc.Interface, VLANID: sc.VLANID,
			Subnet: sc.Subnet, GatewayIP: sc.GatewayIP, GatewayMAC: sc.GatewayMAC}
		if _, err := e.pendingAuth(ctx, tx, agentID, n); err != nil {
			return err
		}
		var status, decided string
		if err := tx.QueryRowContext(ctx, `SELECT z.status, COALESCE(z.decided_at,'') FROM scan_authorizations z JOIN agents a ON a.network_id = z.network_id
			WHERE a.id = ? AND z.router_key = ?`, agentID, n.Key).Scan(&status, &decided); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if slices.Contains([]string{AuthAuthorized, AuthLegacy}, status) ||
			status == AuthDenied && store.FormatTime(observedAt) < decided {
			kept = append(kept, sc)
		}
	}
	if len(kept) == total {
		return nil
	}
	e.log.Warn("varredura de rede sem autorização descartada (agente antigo; atualize o agente)", "agent_id", agentID, "result_id", resultID,
		"kept", len(kept), "total", total)
	sr.Scopes = kept
	raw, err := json.Marshal(sr)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE results SET data = ? WHERE result_id = ?`, string(raw), resultID)
	return err
}
