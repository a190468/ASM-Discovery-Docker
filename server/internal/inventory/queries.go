package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Consultas de leitura para a API. Todas recebem a rede: quem chama (a API) já
// conferiu que o usuário tem papel nela. Nenhuma consulta devolve dados de
// outra rede (RBAC na camada de dados, ARCHITECTURE.md §3.1).

// ErrNotFound indica registro inexistente (ou de outra rede).
var ErrNotFound = errors.New("não encontrado")

// Network é uma rede (cliente).
type Network struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RenameNetwork troca o nome da rede. Devolve o nome anterior.
func (e *Engine) RenameNetwork(ctx context.Context, id, name string) (string, error) {
	var old string
	if err := e.db.QueryRowContext(ctx, `SELECT name FROM networks WHERE id = ?`, id).Scan(&old); err != nil {
		return "", err
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE networks SET name = ? WHERE id = ?`, name, id); err != nil {
		return "", err
	}
	return old, nil
}

// Networks devolve as redes não arquivadas entre ids, em ordem de nome.
func (e *Engine) Networks(ctx context.Context, ids []string) ([]Network, error) {
	out := []Network{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := e.db.QueryContext(ctx, `SELECT id, name FROM networks WHERE archived = 0 AND id IN (`+placeholders(len(ids))+`) ORDER BY name, id`, //nolint:gosec // G202: só marcadores "?"
		anys(ids)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n Network
		if err := rows.Scan(&n.ID, &n.Name); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Port é uma porta aberta de um aparelho.
type Port struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"` // tcp | udp
	// Miss1: UDP sem resposta na última sondagem (ainda conta como aberta).
	Miss1 bool `json:"miss1,omitempty"`
}

// Device é um aparelho como a lista da interface mostra.
type Device struct {
	ID             string   `json:"id"`
	RouterID       string   `json:"router_id"`
	IP             string   `json:"ip"`
	MAC            string   `json:"mac"`
	PrivateMAC     bool     `json:"private_mac"`
	Name           string   `json:"name"`          // custom_name, senão detected_name
	DetectedName   string   `json:"detected_name"` //
	Hostname       string   `json:"hostname"`
	NetBIOS        string   `json:"netbios,omitempty"`
	Type           string   `json:"type"` // custom_type, senão detected_type
	DetectedType   string   `json:"detected_type"`
	Model          string   `json:"model"`
	Vendor         string   `json:"vendor"`
	CustomName     string   `json:"custom_name"` // o que o usuário digitou ("" = usa o detectado)
	CustomType     string   `json:"custom_type"`
	Room           string   `json:"room"`
	Owner          string   `json:"owner"`
	Purchase       string   `json:"purchase"` // AAAA-MM
	Notes          string   `json:"notes"`
	Criticality    string   `json:"criticality"` // high | medium | low | "" (não informada)
	Impact         string   `json:"impact"`      // o que para se o aparelho parar
	Leak           string   `json:"leak"`        // estrago se os dados vazarem: high | medium | low | ""
	LeakData       string   `json:"leak_data"`   // que dados são
	Favorite       bool     `json:"favorite"`
	IsGateway      bool     `json:"is_gateway"`
	IsAgent        bool     `json:"is_agent"`
	State          string   `json:"state"` // new | online | absent | unknown
	RTTms          *float64 `json:"rtt_ms"`
	FirstSeenAt    string   `json:"first_seen_at"`
	LastSeenAt     string   `json:"last_seen_at"`
	PortsCheckedAt string   `json:"ports_checked_at,omitempty"`
	Ports          []Port   `json:"ports"`
	// Sources: fontes que viram o aparelho na última rodada (arp, mdns, ssdp…);
	// Services: serviços mDNS anunciados. Vão para o Exportar CSV.
	Sources  []string `json:"sources"`
	Services []string `json:"services"`
	// SameMAC: ids dos outros aparelhos presentes com o mesmo MAC (computador e
	// suas máquinas virtuais, por exemplo).
	SameMAC []string `json:"same_mac,omitempty"`
	// Cards: as outras placas de rede do aparelho (cabo e Wi-Fi, por exemplo).
	Cards []Card `json:"cards,omitempty"`
}

// Devices lista os aparelhos (não mesclados) da rede, com as portas abertas.
func (e *Engine) Devices(ctx context.Context, networkID string) ([]Device, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, d.router_id, COALESCE(d.current_ip,''), COALESCE(d.current_mac,''),
		COALESCE((SELECT m.is_private_mac FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac), 0),
		COALESCE(d.custom_name,''), COALESCE(d.detected_name,''), COALESCE(d.detected_hostname,''), COALESCE(d.detected_netbios,''),
		COALESCE(d.detected_sources,''), COALESCE(d.detected_services,''),
		COALESCE(d.custom_type,''), COALESCE(d.detected_type,''), COALESCE(d.detected_model,''), COALESCE(d.vendor,''),
		COALESCE(d.room,''), COALESCE(d.owner,''), COALESCE(d.purchase_ym,''), COALESCE(d.notes,''),
		COALESCE(d.criticality,''), COALESCE(d.impact,''), COALESCE(d.leak,''), COALESCE(d.leak_data,''), d.is_favorite, d.is_gateway,
		EXISTS (SELECT 1 FROM agent_scopes s WHERE s.router_id = d.router_id AND (s.agent_ip = d.current_ip
			OR s.agent_ip IN (SELECT c.ip FROM device_cards c WHERE c.device_id = d.id))),
		d.presence_state, d.last_latency_ms, d.first_seen_at, d.last_seen_at, COALESCE(d.ports_checked_at,'')
		FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL`, networkID)
	if err != nil {
		return nil, err
	}
	out := []Device{}
	idx := map[string]int{}
	for rows.Next() {
		var d Device
		var rtt sql.NullFloat64
		var sources, services string
		if err := rows.Scan(&d.ID, &d.RouterID, &d.IP, &d.MAC, &d.PrivateMAC, &d.CustomName, &d.DetectedName, &d.Hostname,
			&d.NetBIOS, &sources, &services,
			&d.CustomType, &d.DetectedType, &d.Model, &d.Vendor, &d.Room, &d.Owner, &d.Purchase, &d.Notes, &d.Criticality, &d.Impact, &d.Leak, &d.LeakData, &d.Favorite, &d.IsGateway, &d.IsAgent,
			&d.State, &rtt, &d.FirstSeenAt, &d.LastSeenAt, &d.PortsCheckedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		d.Name = firstNonEmpty(d.CustomName, d.DetectedName)
		d.Type = firstNonEmpty(d.CustomType, d.DetectedType)
		d.Sources = strings.Fields(sources)
		d.Services = strings.Fields(services)
		// O RTT é o da última rodada em que o aparelho respondeu: só faz
		// sentido mostrar com ele online (no original o RTT nem é persistido).
		if rtt.Valid && (d.State == StateOnline || d.State == StateNew) {
			v := rtt.Float64
			d.RTTms = &v
		}
		d.Ports = []Port{}
		idx[d.ID] = len(out)
		out = append(out, d)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	prow, err := e.db.QueryContext(ctx, `SELECT p.device_id, p.proto, p.port, p.state FROM port_states p
		JOIN devices d ON d.id = p.device_id JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND p.state IN ('open','miss1')
		ORDER BY p.proto, p.port`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = prow.Close() }()
	for prow.Next() {
		var id, proto, state string
		var port int
		if err := prow.Scan(&id, &proto, &port, &state); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].Ports = append(out[i].Ports, Port{Port: port, Proto: proto, Miss1: state == PortMiss1})
		}
	}
	if err := prow.Err(); err != nil {
		return nil, err
	}
	cards, err := cardsWhere(ctx, e.db, `r.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		for _, c := range cards[out[i].ID] {
			out[i].Cards = append(out[i].Cards, Card{IP: c.ip, MAC: c.mac, PrivateMAC: isPrivateMAC(c.mac), Present: c.present})
		}
	}
	markSameMAC(out)
	sortDevices(out)
	return out, nil
}

func markSameMAC(ds []Device) {
	ids := map[string][]string{}
	keys := func(d *Device) []string {
		if d.State == StateAbsent {
			return nil
		}
		var out []string
		if d.MAC != "" {
			out = append(out, d.RouterID+"|"+d.MAC)
		}
		for _, c := range d.Cards {
			if c.Present {
				out = append(out, d.RouterID+"|"+c.MAC)
			}
		}
		return out
	}
	for i := range ds {
		for _, k := range keys(&ds[i]) {
			ids[k] = append(ids[k], ds[i].ID)
		}
	}
	for i := range ds {
		for _, k := range keys(&ds[i]) {
			for _, id := range ids[k] {
				if id != ds[i].ID && !slices.Contains(ds[i].SameMAC, id) {
					ds[i].SameMAC = append(ds[i].SameMAC, id)
				}
			}
		}
	}
}

// sortDevices segue o RefreshList do original: online e novos primeiro, depois
// os demais, cada faixa por IP numérico crescente (IP vazio no fim).
func sortDevices(ds []Device) {
	key := func(d *Device) uint64 {
		var k uint64
		if d.State == StateAbsent || d.State == StateUnknown {
			k = 1 << 33
		}
		return k + ipKey(d.IP)
	}
	sort.SliceStable(ds, func(i, j int) bool { return key(&ds[i]) < key(&ds[j]) })
}

func ipKey(ip string) uint64 {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return 0xFFFFFFFF
	}
	var v uint64
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return 0xFFFFFFFF
		}
		v = v<<8 | uint64(n)
	}
	return v
}

// ScanPoint é uma rodada para os cartões de resumo (scans v2 do original).
type ScanPoint struct {
	ObservedAt string   `json:"observed_at"`
	Online     int      `json:"online"`
	Total      int      `json:"total"`
	Types      *int     `json:"types"`
	OpenPorts  *int     `json:"open_ports"`
	AvgRTTms   *float64 `json:"avg_rtt_ms"`
	RTTCount   int      `json:"rtt_count"`
}

// TypeCount é uma categoria do cartão "Tipos de aparelho".
type TypeCount struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// Summary alimenta os 4 cartões de resumo.
type Summary struct {
	// Scans: últimas 12 rodadas aplicadas, da mais antiga para a mais recente.
	Scans []ScanPoint `json:"scans"`
	// Types: aparelhos online por tipo (tipo do usuário antes do detectado),
	// do mais comum para o menos comum.
	Types []TypeCount `json:"types"`
}

// SummaryScans é quantas rodadas os cartões mostram.
const SummaryScans = 12

// Summary devolve os dados dos cartões de resumo da rede.
func (e *Engine) Summary(ctx context.Context, networkID string) (*Summary, error) {
	// Uma rodada = um SCAN_RESULT (result_id), que pode cobrir vários
	// roteadores/sub-redes do agente: os contadores somam, e o RTT médio é
	// ponderado pelos aparelhos medidos. Tipos somam por roteador (um tipo
	// presente em dois roteadores conta duas vezes).
	rows, err := e.db.QueryContext(ctx, `SELECT observed_at, online, total, types, ports, avg_rtt, rtts FROM (
		SELECT MAX(s.observed_at) AS observed_at, MAX(s.id) AS id, SUM(s.online_count) AS online, SUM(s.total_count) AS total,
			SUM(s.type_count) AS types, SUM(s.open_ports) AS ports,
			SUM(s.avg_rtt_ms * s.rtt_count) / NULLIF(SUM(CASE WHEN s.avg_rtt_ms IS NOT NULL THEN s.rtt_count END), 0) AS avg_rtt,
			SUM(s.rtt_count) AS rtts
		FROM scans s JOIN routers r ON r.id = s.router_id
		WHERE r.network_id = ? AND s.applied = 1
		GROUP BY s.result_id ORDER BY MAX(s.observed_at) DESC, MAX(s.id) DESC LIMIT ?) ORDER BY observed_at, id`,
		networkID, SummaryScans)
	if err != nil {
		return nil, err
	}
	sum := &Summary{Scans: []ScanPoint{}, Types: []TypeCount{}}
	for rows.Next() {
		var p ScanPoint
		var types, ports sql.NullInt64
		var avg sql.NullFloat64
		if err := rows.Scan(&p.ObservedAt, &p.Online, &p.Total, &types, &ports, &avg, &p.RTTCount); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if types.Valid {
			v := int(types.Int64)
			p.Types = &v
		}
		if ports.Valid {
			v := int(ports.Int64)
			p.OpenPorts = &v
		}
		if avg.Valid {
			v := avg.Float64
			p.AvgRTTms = &v
		}
		sum.Scans = append(sum.Scans, p)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	trows, err := e.db.QueryContext(ctx, `SELECT COALESCE(NULLIF(d.custom_type,''), NULLIF(d.detected_type,''), 'Desconhecido') AS t, COUNT(*)
		FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND d.presence_state IN ('new','online')
		GROUP BY t ORDER BY COUNT(*) DESC, t`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = trows.Close() }()
	for trows.Next() {
		var tc TypeCount
		if err := trows.Scan(&tc.Type, &tc.Count); err != nil {
			return nil, err
		}
		sum.Types = append(sum.Types, tc)
	}
	return sum, trows.Err()
}

// DeviceNetwork devolve a rede de um aparelho (para a API conferir o papel).
func (e *Engine) DeviceNetwork(ctx context.Context, deviceID string) (string, error) {
	var n string
	err := e.db.QueryRowContext(ctx, `SELECT r.network_id FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE d.id = ? AND d.merged_into IS NULL`, deviceID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return n, err
}

// AgentStatus é o estado de um agente da rede, como o banco registra.
type AgentStatus struct {
	ID           string `json:"id"`
	Hostname     string `json:"hostname,omitempty"`
	Version      string `json:"version,omitempty"`
	Status       string `json:"status"` // online | offline
	LastSeenAt   string `json:"last_seen_at,omitempty"`
	OfflineSince string `json:"offline_since,omitempty"`
	// NetworkID é o local onde o agente foi pareado. Em ServingAgents, um
	// agente de outro local aparece porque enxerga um roteador movido para cá.
	NetworkID string `json:"network_id,omitempty"`
}

// NetworkAgents lista os agentes da rede.
func (e *Engine) NetworkAgents(ctx context.Context, networkID string) ([]AgentStatus, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, COALESCE(hostname,''), COALESCE(version,''), status,
		COALESCE(last_seen_at,''), COALESCE(offline_since,'') FROM agents WHERE network_id = ? AND revoked_at IS NULL ORDER BY id`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []AgentStatus{}
	for rows.Next() {
		var a AgentStatus
		if err := rows.Scan(&a.ID, &a.Hostname, &a.Version, &a.Status, &a.LastSeenAt, &a.OfflineSince); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentNetwork devolve a rede de um agente.
func (e *Engine) AgentNetwork(ctx context.Context, agentID string) (string, error) {
	var n string
	err := e.db.QueryRowContext(ctx, `SELECT network_id FROM agents WHERE id = ?`, agentID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return n, err
}

// currentRouters são os roteadores que o agente viu na última varredura dele.
// agent_scopes guarda todos os que ele já viu: depois de levar o computador para
// outra rede, os aparelhos da rede anterior continuam no banco como online, e um
// alvo fora das sub-redes atuais faz o agente recusar o comando inteiro.
const currentRouters = `(SELECT s.router_id FROM agent_scopes s WHERE s.agent_id = ?
	AND s.last_scan_at IS (SELECT MAX(m.last_scan_at) FROM agent_scopes m WHERE m.agent_id = s.agent_id))`

// AgentScanCIDRs devolve as sub-redes já vistas pelo agente (escopos),
// inclusive as de redes onde ele não está mais.
func (e *Engine) AgentScanCIDRs(ctx context.Context, agentID string) ([]string, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT DISTINCT interface, subnet_cidr FROM agent_scopes WHERE agent_id = ? ORDER BY subnet_cidr`, agentID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var ifc, c string
		if err := rows.Scan(&ifc, &c); err != nil {
			return nil, err
		}
		if !proto.IsVirtualInterface(ifc) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// ProbeTargets devolve os IPs dos aparelhos online cobertos pelo agente cuja
// última sondagem de portas é mais velha que maxAge (ou nunca aconteceu),
// como a sondagem diária do original.
func (e *Engine) ProbeTargets(ctx context.Context, agentID string, maxAge time.Duration) ([]string, error) {
	cut := store.FormatTime(e.now().Add(-maxAge))
	rows, err := e.db.QueryContext(ctx, `SELECT DISTINCT a.ip FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id
		WHERE d.merged_into IS NULL AND d.presence_state IN ('new','online')
		  AND d.router_id IN `+currentRouters+`
		  AND (d.ports_checked_at IS NULL OR d.ports_checked_at < ?
		    OR EXISTS (SELECT 1 FROM `+deviceAddrs+` b WHERE b.device_id = d.id AND b.checked_ip IS NOT b.ip))
		ORDER BY a.ip`, agentID, cut)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// ManualProbeTargets devolve os IPs para a sondagem pedida pela tela "Sondar
// portas": todos os aparelhos online cobertos pelo agente, sem olhar a idade
// da última sondagem (como o SidebarProbe da v0.8.5, full=True). Com deviceID,
// só aquele aparelho, se estiver online e coberto pelo agente.
//
// networkID limita aos roteadores do local (um agente pode enxergar roteadores
// de dois locais depois de "Mover para outra rede"); vazio = todos.
func (e *Engine) ManualProbeTargets(ctx context.Context, agentID, networkID, deviceID string) ([]string, error) {
	q := `SELECT DISTINCT a.ip FROM devices d JOIN ` + deviceAddrs + ` a ON a.device_id = d.id
		WHERE d.merged_into IS NULL AND d.presence_state IN ('new','online')
		  AND d.router_id IN ` + currentRouters
	args := []any{agentID}
	if networkID != "" {
		q += ` AND d.router_id IN (SELECT id FROM routers WHERE network_id = ?)`
		args = append(args, networkID)
	}
	if deviceID != "" {
		q += ` AND d.id = ?`
		args = append(args, deviceID)
	}
	rows, err := e.db.QueryContext(ctx, q+` ORDER BY a.ip`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func anys(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// SessionLog alimenta o rodapé "Log da sessão" (v0.8.5): a última rodada da
// rede e, se veio depois dela, a última sondagem de portas.
type SessionLog struct {
	Scan  *SessionScan  `json:"scan"`
	Probe *SessionProbe `json:"probe"`
}

// SessionScan é uma rodada (um SCAN_RESULT), com os escopos somados.
type SessionScan struct {
	ObservedAt string `json:"observed_at"`
	Total      int    `json:"total"` // aparelhos no inventário
	ScanLog
}

// SessionProbe é uma sondagem de portas.
type SessionProbe struct {
	ObservedAt string `json:"observed_at"`
	ProbeLog
}

// SessionLog devolve o log da sessão da rede. Rodada sem log_json (gravada
// antes da migration 0005) volta só com os totais.
func (e *Engine) SessionLog(ctx context.Context, networkID string) (*SessionLog, error) {
	out := &SessionLog{}
	rows, err := e.db.QueryContext(ctx, `SELECT s.observed_at, s.total_count, s.new_count, s.device_count, COALESCE(s.log_json, ''), s.agent_id
		FROM scans s JOIN routers r ON r.id = s.router_id
		WHERE r.network_id = ? AND s.applied = 1 AND s.result_id = (
			SELECT s2.result_id FROM scans s2 JOIN routers r2 ON r2.id = s2.router_id
			WHERE r2.network_id = ? AND s2.applied = 1 ORDER BY s2.observed_at DESC, s2.id DESC LIMIT 1)
		ORDER BY s.id`, networkID, networkID)
	if err != nil {
		return nil, err
	}
	var agentID string
	for rows.Next() {
		var at, raw, agent string
		var total, newCount, devices int
		if err := rows.Scan(&at, &total, &newCount, &devices, &raw, &agent); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var l ScanLog
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &l); err != nil {
				e.log.Warn("log_json inválido em scans", "err", err)
			}
		} else {
			l.New, l.Responded = newCount, devices
		}
		if out.Scan == nil {
			out.Scan = &SessionScan{ObservedAt: at}
			agentID = agent
		}
		out.Scan.Total += total
		out.Scan.add(&l)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out.Scan == nil {
		return out, nil
	}

	var at, raw string
	err = e.db.QueryRowContext(ctx, `SELECT observed_at, COALESCE(log_json, '') FROM probe_runs
		WHERE agent_id = ? AND observed_at >= ? ORDER BY observed_at DESC, id DESC LIMIT 1`, agentID, out.Scan.ObservedAt).Scan(&at, &raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	case raw != "":
		p := &SessionProbe{ObservedAt: at}
		if err := json.Unmarshal([]byte(raw), &p.ProbeLog); err == nil {
			out.Probe = p
		}
	}
	return out, nil
}

// add soma um escopo à rodada. A duração e a ordem na sessão são da rodada
// inteira (iguais em todos os escopos).
func (s *SessionScan) add(l *ScanLog) {
	s.SessionSeq = max(s.SessionSeq, l.SessionSeq)
	s.DurationMS = max(s.DurationMS, l.DurationMS)
	s.Responded += l.Responded
	s.SourceARP += l.SourceARP
	s.SourceMDNS += l.SourceMDNS
	s.SourceSSDP += l.SourceSSDP
	s.SourceNetBIOS += l.SourceNetBIOS
	s.SourceWSD += l.SourceWSD
	s.Named += l.Named
	s.WithVendor += l.WithVendor
	s.PrivateMAC += l.PrivateMAC
	s.Unknown += l.Unknown
	s.New += l.New
	s.Returned += l.Returned
	s.Absent += l.Absent
	s.Changed += l.Changed
	for _, w := range l.Warnings {
		if !slices.Contains(s.Warnings, w) {
			s.Warnings = append(s.Warnings, w)
		}
	}
	if l.Stats == nil {
		return
	}
	if s.Stats == nil {
		s.Stats = &proto.ScanStats{}
	}
	st := s.Stats
	st.PacketsMDNS += l.Stats.PacketsMDNS
	st.PacketsSSDP += l.Stats.PacketsSSDP
	st.PacketsNetBIOS += l.Stats.PacketsNetBIOS
	st.PacketsWSD += l.Stats.PacketsWSD
	st.SocketErrors += l.Stats.SocketErrors
	if l.Stats.LastSocketError != "" {
		st.LastSocketError = l.Stats.LastSocketError
	}
	st.ARPTable += l.Stats.ARPTable
	st.ARPSweep += l.Stats.ARPSweep
}

// SchemaVersion é a versão do schema do banco (PRAGMA user_version).
func (e *Engine) SchemaVersion(ctx context.Context) (int, error) { return e.db.Version(ctx) }

func autoScanKey(networkID string) string { return "auto_scan." + networkID }

// AutoScan diz se a varredura automática da rede está ligada (padrão: sim,
// como o "repeat_scan" da v0.8.5 na primeira vez).
func (e *Engine) AutoScan(ctx context.Context, networkID string) (bool, error) {
	var v string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, autoScanKey(networkID)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return v != "0", err
}

// SetAutoScan grava a escolha do interruptor de repetição da rede.
func (e *Engine) SetAutoScan(ctx context.Context, networkID string, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	_, err := e.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, autoScanKey(networkID), v)
	return err
}
