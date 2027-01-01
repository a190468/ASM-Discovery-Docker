package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/classify"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// deviceRow é o que o motor lê de devices.
type deviceRow struct {
	id, ip, mac, state           string
	name, hostname, netbios      string
	typ, model, services, vendor string
	isGateway, macPrivate        bool
	missed                       int
}

const deviceCols = `d.id, COALESCE(d.current_ip,''), COALESCE(d.current_mac,''), d.presence_state,
	COALESCE(d.detected_name,''), COALESCE(d.detected_hostname,''), COALESCE(d.detected_netbios,''),
	COALESCE(d.detected_type,''), COALESCE(d.detected_model,''), COALESCE(d.detected_services,''),
	COALESCE(d.vendor,''), d.is_gateway, d.missed_scans,
	COALESCE((SELECT m.is_private_mac FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac), 0)`

func scanDevice(row interface{ Scan(...any) error }) (*deviceRow, error) {
	var d deviceRow
	err := row.Scan(&d.id, &d.ip, &d.mac, &d.state, &d.name, &d.hostname, &d.netbios, &d.typ, &d.model,
		&d.services, &d.vendor, &d.isGateway, &d.missed, &d.macPrivate)
	return &d, err
}

func queryDevices(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]*deviceRow, error) {
	// where vem só de constantes deste pacote; os valores vão por parâmetro.
	rows, err := tx.QueryContext(ctx, `SELECT `+deviceCols+` FROM devices d WHERE d.merged_into IS NULL AND `+where, args...) //nolint:gosec // G202: sem entrada externa no SQL

	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*deviceRow
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// round é o estado de uma rodada (um escopo de um SCAN_RESULT).
type round struct {
	routerID, ref      string
	observed, created  string
	seen               map[string]bool
	newCount, rttCount int
	rttSum             float64
	log                ScanLog
	macs               *macPlan
}

// ScanLog são os fatos de uma rodada para o log da sessão (scans.log_json),
// os mesmos números do OnScanFinished e do RecordScan da v0.8.5.
type ScanLog struct {
	SessionSeq int   `json:"session_seq,omitempty"`
	DurationMS int64 `json:"duration_ms"`
	Responded  int   `json:"responded"`
	// Por fonte: ARP = tabela do kernel ou sweep.
	SourceARP     int `json:"source_arp"`
	SourceMDNS    int `json:"source_mdns"`
	SourceSSDP    int `json:"source_ssdp"`
	SourceNetBIOS int `json:"source_netbios"`
	SourceWSD     int `json:"source_wsd"`
	Named         int `json:"named"`
	WithVendor    int `json:"with_vendor"`
	PrivateMAC    int `json:"private_mac"`
	Unknown       int `json:"unknown"`
	// Banco: o que a rodada mudou no inventário.
	New      int `json:"new"`
	Returned int `json:"returned"`
	Absent   int `json:"absent"`
	Changed  int `json:"changed"`
	// Stats do agente (pacotes, erros de socket, ARP); nil em agente antigo.
	Stats    *proto.ScanStats `json:"stats,omitempty"`
	Warnings []string         `json:"warnings,omitempty"`
}

func (e *Engine) applyScan(ctx context.Context, tx *sql.Tx, agentID, resultID string, observedAt time.Time, sr *proto.ScanResult) error {
	observed := store.FormatTime(observedAt)
	var nets []string // redes com rodada aplicada, para a lista aprovada
	// Redes que não tinham roteador antes desta rodada: os roteadores criados
	// nela (ex.: um agente com várias VLANs na primeira varredura) entram
	// confirmados, sem o aviso "Roteador novo".
	fresh := map[string]bool{}
	for i := range sr.Scopes {
		sc := &sr.Scopes[i]
		// Agente antigo que ainda varre as pontes do Docker (docker0, br-<id>):
		// nelas só há o próprio host e containers, que não são aparelhos da LAN.
		if proto.IsVirtualInterface(sc.Interface) {
			continue
		}
		routerID, lastScan, err := e.ensureRouter(ctx, tx, agentID, sc, observed, fresh)
		if err != nil {
			return err
		}
		var vlan any
		if sc.VLANID > 0 {
			vlan = sc.VLANID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_scopes (agent_id, router_id, interface, subnet_cidr, vlan_id, agent_ip, agent_mac, last_scan_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(agent_id, router_id, interface) DO UPDATE SET subnet_cidr = excluded.subnet_cidr, vlan_id = excluded.vlan_id,
				agent_ip = excluded.agent_ip, agent_mac = excluded.agent_mac, last_scan_at = MAX(COALESCE(last_scan_at, ''), excluded.last_scan_at)`,
			agentID, routerID, sc.Interface, sc.Subnet, vlan, nullStr(sc.AgentIP), nullStr(sc.AgentMAC), observed); err != nil {
			return err
		}

		// Rodada fora de ordem (o buffer reenviou depois de uma rodada mais nova):
		// fica registrada, mas não mexe em presença nem gera eventos.
		late := lastScan != "" && observed < lastScan
		r := &round{routerID: routerID, ref: "scan:" + resultID, observed: observed, created: e.nowStr(), seen: map[string]bool{}}
		r.log = ScanLog{SessionSeq: sr.SessionSeq, Responded: len(sc.Devices), Stats: sc.Stats, Warnings: sr.Warnings}
		if sr.FinishedAt > sr.StartedAt && sr.StartedAt > 0 {
			r.log.DurationMS = sr.FinishedAt - sr.StartedAt
		}
		for j := range sc.Devices {
			r.log.countSources(&sc.Devices[j])
		}
		if !late {
			if r.macs, err = e.planMACs(ctx, tx, routerID, sc); err != nil {
				return err
			}
			for j := range r.macs.devices {
				if err := e.upsertDevice(ctx, tx, r, &r.macs.devices[j]); err != nil {
					return err
				}
			}
			// Só rodada com varredura ativa conta como "executada" para ausência:
			// com só fontes passivas, não responder não prova nada.
			if sc.Swept {
				if err := e.countMisses(ctx, tx, r); err != nil {
					return err
				}
			}
			if err := e.applyCards(ctx, tx, r, sc.Swept); err != nil {
				return err
			}
			if err := saveOverlaps(ctx, tx, r, sc.GatewayMAC); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE routers SET last_scan_at = ?, gateway_ip = COALESCE(?, gateway_ip), subnet_cidr = ? WHERE id = ?`,
				observed, nullStr(sc.GatewayIP), sc.Subnet, routerID); err != nil {
				return err
			}
			var net string
			if err := tx.QueryRowContext(ctx, `SELECT network_id FROM routers WHERE id = ?`, routerID).Scan(&net); err != nil {
				return err
			}
			if !slices.Contains(nets, net) {
				nets = append(nets, net)
			}
		}

		var online, total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE presence_state IN ('new','online')), COUNT(*)
			FROM devices WHERE router_id = ? AND merged_into IS NULL`, routerID).Scan(&online, &total); err != nil {
			return err
		}
		types, ports, err := routerSummary(ctx, tx, routerID)
		if err != nil {
			return err
		}
		var avg any
		if r.rttCount > 0 {
			avg = r.rttSum / float64(r.rttCount)
		}
		r.log.New = r.newCount
		logJSON, err := json.Marshal(r.log)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scans (router_id, agent_id, result_id, scan_id, interface, started_at, finished_at,
			observed_at, swept, applied, device_count, new_count, online_count, total_count, avg_rtt_ms, rtt_count, type_count, open_ports, log_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			routerID, agentID, resultID, nullStr(sr.ScanID), sc.Interface, msTime(sr.StartedAt), msTime(sr.FinishedAt),
			observed, b2i(sc.Swept), b2i(!late), len(sc.Devices), r.newCount, online, total, avg, r.rttCount, types, ports, string(logJSON)); err != nil {
			return err
		}
	}
	// Aparelhos autorizados: com a rede aprovada, quem está fora da lista vira
	// pendente (SyncApproval do original, depois de cada varredura).
	for _, net := range nets {
		if _, err := e.syncApproval(ctx, tx, net, observed); err != nil {
			return err
		}
	}
	return nil
}

// routerSummary conta, no roteador, os tipos distintos entre os aparelhos
// online (tipo do usuário antes do detectado, sem "Desconhecido") e as portas
// abertas desses aparelhos (scans v2 do original, usados nos cartões de
// resumo). UDP em miss1 ainda conta como aberta.
func routerSummary(ctx context.Context, tx *sql.Tx, routerID string) (types, ports int, err error) {
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(DISTINCT t) FROM (SELECT COALESCE(NULLIF(custom_type,''), NULLIF(detected_type,'')) AS t FROM devices
		  WHERE router_id = ? AND merged_into IS NULL AND presence_state IN ('new','online')) WHERE t IS NOT NULL AND t <> 'Desconhecido'),
		(SELECT COUNT(*) FROM port_states p JOIN devices d ON d.id = p.device_id
		  WHERE d.router_id = ? AND d.merged_into IS NULL AND d.presence_state IN ('new','online') AND d.missed_scans = 0
		    AND p.state IN ('open','miss1'))`,
		routerID, routerID).Scan(&types, &ports)
	return types, ports, err
}

func msTime(ms int64) any {
	if ms <= 0 {
		return nil
	}
	return store.FormatTime(time.UnixMilli(ms))
}

// ensureRouter acha ou cria o roteador do escopo (chave: MAC do gateway, ou a
// sub-rede quando não há gateway com MAC). Devolve id e last_scan_at.
func (e *Engine) ensureRouter(ctx context.Context, tx *sql.Tx, agentID string, sc *proto.ScanScope, observed string,
	fresh map[string]bool) (string, string, error) {
	key := proto.NetworkKey(sc.GatewayMAC, sc.Subnet)
	var netID string
	if err := tx.QueryRowContext(ctx, `SELECT network_id FROM agents WHERE id = ?`, agentID).Scan(&netID); err != nil {
		return "", "", err
	}
	id, last, err := findRouter(ctx, tx, netID, key)
	if err != nil || id != "" {
		return id, last, err
	}
	now := e.nowStr()
	// Os roteadores da primeira rodada do local entram juntos e confirmados.
	var others int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM routers WHERE network_id = ?`, netID).Scan(&others); err != nil {
		return "", "", err
	}
	if others == 0 {
		fresh[netID] = true
	}
	n := newRouter{network: netID, key: key, mac: sc.GatewayMAC, ip: sc.GatewayIP, subnet: sc.Subnet, agentID: agentID, confirmed: fresh[netID]}
	// A resposta da autorização já diz de que rede é o roteador e o cria
	// (placeRouter). Sem isso (a faixa ou a rede dele foi excluída depois), ele
	// vira uma rede separada: nunca entra sozinho na rede de outro lugar.
	if e.requireScanAuth && !fresh[netID] {
		if n.network, err = createNetworkTx(ctx, tx, "Rede nova "+sc.Subnet, now); err != nil {
			return "", "", err
		}
		n.confirmed = true
	}
	id, err = insertRouter(ctx, tx, n, now, observed)
	if err == nil && n.network != netID {
		err = linkRouter(ctx, tx, id, netID)
	}
	return id, "", err
}

// findRouter acha o roteador que os agentes do local netID alimentam com esta
// chave: o do próprio local, ou o de outro local a que um usuário o ligou
// (router_sources), que tem preferência. A chave é informada pelo agente e pode
// se repetir entre clientes, por isso os demais locais não contam. id vazio:
// não há.
func findRouter(ctx context.Context, tx *sql.Tx, netID, key string) (id, lastScan string, err error) {
	var last sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT r.id, r.last_scan_at FROM routers r
		LEFT JOIN router_sources o ON o.router_id = r.id AND o.network_id = ?
		WHERE r.router_key = ? AND (r.network_id = ? OR o.router_id IS NOT NULL)
		ORDER BY o.router_id IS NULL, r.last_scan_at DESC, r.id LIMIT 1`, netID, key, netID).Scan(&id, &last)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return id, last.String, err
}

// linkRouter deixa os agentes do local netID alimentarem um roteador de outro local.
func linkRouter(ctx context.Context, tx *sql.Tx, routerID, netID string) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO router_sources (router_id, network_id) VALUES (?, ?)`, routerID, netID)
	return err
}

// newRouter é um roteador a criar. Sem confirmed, a interface pergunta se ele é
// novo ou se substituiu outro (ReplaceRouter).
type newRouter struct {
	network, key, mac, ip, subnet, agentID string
	confirmed                              bool
}

func insertRouter(ctx context.Context, tx *sql.Tx, n newRouter, now, observed string) (string, error) {
	id := proto.NewID("rtr")
	var confirmed any
	if n.confirmed {
		confirmed = now
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO routers (id, network_id, router_key, gateway_mac, gateway_ip, subnet_cidr, created_at, confirmed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, n.network, n.key, nullStr(strings.ToLower(n.mac)), nullStr(n.ip), n.subnet, now, confirmed); err != nil {
		return "", err
	}
	if err := insertNetEvent(ctx, tx, n.network, n.agentID, id, now, observed, NetEventRouterNew, n.key); err != nil {
		return "", err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor_agent_id, network_id, action, target_type, target_id, detail_json)
		VALUES (?, ?, ?, 'router.auto_created', 'router', ?, json_object('router_key', ?, 'subnet', ?))`,
		now, nullStr(n.agentID), n.network, id, n.key, n.subnet)
	return id, err
}

// findDevice segue o FindAsset do original, menos quando o MAC tem vários IPs ou
// vários registros: aí vale o que planMACs decidiu. reason é o link_reason do MAC
// quando ele é associado a um aparelho que ainda não o tinha.
func (e *Engine) findDevice(ctx context.Context, tx *sql.Tx, r *round, d *proto.ScanDevice, s signals) (*deviceRow, string, error) {
	pick := func(list []*deviceRow) *deviceRow {
		for _, c := range list {
			if !r.seen[c.id] && !r.macs.reserved[c.id] {
				return c
			}
		}
		return nil
	}
	unique := func(list []*deviceRow) *deviceRow {
		var free []*deviceRow
		for _, c := range list {
			if !r.seen[c.id] && !r.macs.reserved[c.id] {
				free = append(free, c)
			}
		}
		if len(free) == 1 {
			return free[0]
		}
		return nil
	}

	if d.MAC == "" {
		list, err := queryDevices(ctx, tx, `d.router_id = ? AND d.current_ip = ? ORDER BY d.last_seen_at DESC`, r.routerID, d.IP)
		if err != nil {
			return nil, "", err
		}
		return pick(list), "", nil
	}
	planned, shared := r.macs.assign[d.IP]
	if planned != nil {
		return planned, "", nil
	}
	list, err := queryDevices(ctx, tx, `d.router_id = ? AND d.id IN (SELECT device_id FROM device_macs WHERE mac = ?) ORDER BY d.last_seen_at DESC`,
		r.routerID, d.MAC)
	if err != nil {
		return nil, "", err
	}
	if len(list) > 0 && !shared {
		return list[0], "", nil
	}
	// Órfão sem MAC no mesmo IP, candidato único que não apareceu nesta rodada.
	list, err = queryDevices(ctx, tx, `d.router_id = ? AND d.current_ip = ? AND COALESCE(d.current_mac,'') = ''`, r.routerID, d.IP)
	if err != nil {
		return nil, "", err
	}
	if c := unique(list); c != nil {
		return c, "orphan_ip", nil
	}
	if !d.PrivateMAC || shared {
		return nil, "", nil
	}
	// MAC privado: mesmo nome mDNS, depois mesmo hostname, entre aparelhos com
	// MAC privado. Só com candidato único.
	privWhere := `d.router_id = ? AND EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac AND m.is_private_mac = 1)`
	if s.friendly != "" {
		list, err = queryDevices(ctx, tx, privWhere+` AND d.detected_name = ?`, r.routerID, s.friendly)
		if err != nil {
			return nil, "", err
		}
		if c := unique(list); c != nil {
			return c, "mdns_name", nil
		}
	}
	if s.hostname != "" {
		list, err = queryDevices(ctx, tx, privWhere+` AND d.detected_hostname = ?`, r.routerID, s.hostname)
		if err != nil {
			return nil, "", err
		}
		if c := unique(list); c != nil {
			return c, "hostname", nil
		}
	}
	return nil, "", nil
}

// upsertDevice aplica um aparelho visto na rodada (UpsertAsset do original).
func (e *Engine) upsertDevice(ctx context.Context, tx *sql.Tx, r *round, d *proto.ScanDevice) error {
	d.MAC = strings.ToLower(d.MAC)
	// A base do servidor pode ser mais nova que a do agente (Atualizar
	// fabricantes): quando ela conhece o prefixo, vale ela.
	if e.vendors != nil && d.MAC != "" && !d.PrivateMAC {
		if v := e.vendors.Lookup(d.MAC); v != "" && v != d.Vendor {
			cp := *d
			cp.Vendor = v
			d = &cp
		}
	}
	raw := signalsFrom(d)
	old, reason, err := e.findDevice(ctx, tx, r, d, raw)
	if err != nil {
		return err
	}
	s := merge(r.macs.cleanForeign(d.IP, old), raw)
	if old != nil {
		if s.macPorts, err = hasMacPorts(ctx, tx, old.id); err != nil {
			return err
		}
	}
	cls := s.classify()
	if old != nil {
		cls.Type = classify.Stable(old.typ, cls.Type)
	}
	name := s.name()
	r.log.countSignals(name, s.vendor, d.PrivateMAC, cls.Type)
	sources := strings.Join(d.Sources, " ")
	services := strings.Join(s.services, " ")
	var rtt any
	if d.RTTMs > 0 {
		rtt = d.RTTMs
		r.rttSum += d.RTTMs
		r.rttCount++
	}

	if old == nil {
		id := proto.NewID("dev")
		r.seen[id] = true
		r.newCount++
		if _, err := tx.ExecContext(ctx, `INSERT INTO devices (id, router_id, current_ip, current_mac, detected_name, detected_hostname,
			detected_netbios, detected_type, detected_model, detected_services, detected_sources, vendor, is_gateway,
			presence_state, missed_scans, seen_count, last_latency_ms, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', 0, 1, ?, ?, ?)`,
			id, r.routerID, nullStr(d.IP), nullStr(d.MAC), nullStr(name), nullStr(s.hostname), nullStr(s.netbios),
			cls.Type, nullStr(s.model), nullStr(services), sources, nullStr(s.vendor), b2i(s.isGateway),
			rtt, r.observed, r.observed); err != nil {
			return err
		}
		if err := e.linkMAC(ctx, tx, id, d, "first_seen", r.observed); err != nil {
			return err
		}
		return insertHistory(ctx, tx, id, r.created, r.observed, OriginScan, EventNew, "", "",
			strings.TrimSpace(d.IP+" "+d.MAC), r.ref)
	}

	r.seen[old.id] = true
	if old.state == StateAbsent {
		r.log.Returned++
	}
	if (old.typ != "" && old.typ != cls.Type) || (d.IP != "" && old.ip != "" && d.IP != old.ip) ||
		(d.MAC != "" && old.mac != "" && d.MAC != old.mac) {
		r.log.Changed++
	}
	// Ordem do original: voltou, tipo, IP, MAC.
	if old.state == StateAbsent {
		if err := insertHistory(ctx, tx, old.id, r.created, r.observed, OriginScan, EventReturned, "state", StateAbsent, StateOnline, r.ref); err != nil {
			return err
		}
	}
	if old.typ != "" && old.typ != cls.Type {
		if err := insertHistory(ctx, tx, old.id, r.created, r.observed, OriginScan, EventChanged, "type", old.typ, cls.Type, r.ref); err != nil {
			return err
		}
	}
	if d.IP != "" && old.ip != "" && d.IP != old.ip {
		if err := insertHistory(ctx, tx, old.id, r.created, r.observed, OriginScan, EventChanged, "ip", old.ip, d.IP, r.ref); err != nil {
			return err
		}
	}
	if d.MAC != "" && old.mac != "" && d.MAC != old.mac {
		if err := insertHistory(ctx, tx, old.id, r.created, r.observed, OriginScan, EventMACChanged, "mac", old.mac, d.MAC, r.ref); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET current_ip = COALESCE(?, current_ip), current_mac = COALESCE(?, current_mac),
		detected_name = ?, detected_hostname = ?, detected_netbios = ?, detected_type = ?, detected_model = ?,
		detected_services = ?, detected_sources = ?, vendor = COALESCE(?, vendor), is_gateway = ?,
		presence_state = 'online', missed_scans = 0, seen_count = seen_count + 1,
		last_latency_ms = COALESCE(?, last_latency_ms), last_seen_at = ?
		WHERE id = ?`,
		nullStr(d.IP), nullStr(d.MAC), nullStr(name), nullStr(s.hostname), nullStr(s.netbios), cls.Type, nullStr(s.model),
		nullStr(services), sources, nullStr(s.vendor), b2i(s.isGateway), rtt, r.observed, old.id); err != nil {
		return err
	}
	if reason == "" {
		reason = "first_seen"
	}
	return e.linkMAC(ctx, tx, old.id, d, reason, r.observed)
}

// hasMacPorts diz se a última sondagem achou 5000, 7000 e 137/udp abertas
// (classify.Input.MacPorts).
func hasMacPorts(ctx context.Context, tx *sql.Tx, deviceID string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM port_states WHERE device_id = ? AND state IN ('open','miss1')
		AND ((proto = 'tcp' AND port IN (5000, 7000)) OR (proto = 'udp' AND port = 137))`, deviceID).Scan(&n)
	return n == 3, err
}

func (e *Engine) linkMAC(ctx context.Context, tx *sql.Tx, deviceID string, d *proto.ScanDevice, reason, observed string) error {
	if d.MAC == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO device_macs (mac, device_id, is_private_mac, link_reason, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(mac, device_id) DO UPDATE SET last_seen_at = MAX(last_seen_at, excluded.last_seen_at)`,
		d.MAC, deviceID, b2i(d.PrivateMAC), reason, observed, observed)
	return err
}

// countMisses soma uma rodada perdida a cada aparelho do roteador que não
// respondeu e marca ausente na AbsentAfter-ésima seguida.
func (e *Engine) countMisses(ctx context.Context, tx *sql.Tx, r *round) error {
	list, err := queryDevices(ctx, tx, `d.router_id = ?`, r.routerID)
	if err != nil {
		return err
	}
	for _, d := range list {
		if r.seen[d.id] {
			continue
		}
		missed := d.missed + 1
		state := d.state
		if missed >= AbsentAfter && state != StateAbsent {
			if err := insertHistory(ctx, tx, d.id, r.created, r.observed, OriginScan, EventAbsent, "state", state, StateAbsent, r.ref); err != nil {
				return err
			}
			state = StateAbsent
			r.log.Absent++
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET missed_scans = ?, presence_state = ? WHERE id = ?`, missed, state, d.id); err != nil {
			return err
		}
	}
	return nil
}

func (l *ScanLog) countSources(d *proto.ScanDevice) {
	has := func(src ...string) bool {
		for _, x := range src {
			if slices.Contains(d.Sources, x) {
				return true
			}
		}
		return false
	}
	if has(proto.SourceARPTable, proto.SourceARPSweep) {
		l.SourceARP++
	}
	if has(proto.SourceMDNS) {
		l.SourceMDNS++
	}
	if has(proto.SourceSSDP) {
		l.SourceSSDP++
	}
	if has(proto.SourceNetBIOS) {
		l.SourceNetBIOS++
	}
	if has(proto.SourceWSD) {
		l.SourceWSD++
	}
}

// countSignals segue o OnScanFinished: com nome, com fabricante (sem MAC
// privado), MAC privado e tipo desconhecido.
func (l *ScanLog) countSignals(name, vendor string, private bool, typ string) {
	if name != "" {
		l.Named++
	}
	if vendor != "" && !private {
		l.WithVendor++
	}
	if private {
		l.PrivateMAC++
	}
	if typ == "" || typ == classify.TypeUnknown {
		l.Unknown++
	}
}
