package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Verificação do roteador (ROUTER_RESULT), regras do RouterChecker da v0.8.5
// (/mnt/project-files/xojo-v085/roteador.md). O agente manda os fatos; aqui
// ficam a classificação do DNS e os achados upnp_map e dns_unknown, no
// aparelho que é o gateway.

// Regras de achado do roteador.
const (
	RuleUPnPMap    = "upnp_map"
	RuleDNSUnknown = "dns_unknown"
)

// Estados de DNSClass.Status (ClassifyDNS do original).
const (
	DNSOk       = "ok"
	DNSISP      = "isp"     // "provedor": PTR com nome de provedor
	DNSUnknown  = "unknown" // "desconhecido": vira achado dns_unknown
	DNSNotFound = ""
)

// Motivos de DNSClass.Reason (a UI monta o texto).
const (
	DNSReasonRouter   = "router"   // o próprio roteador
	DNSReasonLAN      = "lan"      // outro aparelho da rede local (ex.: Pi-hole)
	DNSReasonExpected = "expected" // marcado como esperado pelo técnico
	DNSReasonKnown    = "known"    // resolvedor público conhecido (Name)
	DNSReasonISP      = "isp"
	DNSReasonUnknown  = "unknown"
)

// riskyInternalPorts: porta interna que deixa a regra UPnP com gravidade alta.
var riskyInternalPorts = []int{21, 22, 23, 2323, 139, 445, 3389, 5900, 5555, 554, 8554, 37777, 34567, 9000, 8000,
	7547, 1900, 3306, 5432, 6379, 27017}

var knownResolvers = map[string]string{
	"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "1.1.1.2": "Cloudflare", "1.0.0.2": "Cloudflare",
	"1.1.1.3": "Cloudflare", "1.0.0.3": "Cloudflare",
	"8.8.8.8": "Google", "8.8.4.4": "Google",
	"9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "9.9.9.10": "Quad9", "9.9.9.11": "Quad9",
	"208.67.222.222": "OpenDNS (Cisco)", "208.67.220.220": "OpenDNS (Cisco)", "208.67.222.123": "OpenDNS (Cisco)",
	"208.67.220.123": "OpenDNS (Cisco)",
	"94.140.14.14":   "AdGuard DNS", "94.140.15.15": "AdGuard DNS", "94.140.14.15": "AdGuard DNS", "94.140.15.16": "AdGuard DNS",
	"185.228.168.9": "CleanBrowsing", "185.228.169.9": "CleanBrowsing", "185.228.168.168": "CleanBrowsing",
	"185.228.169.168": "CleanBrowsing",
	"76.76.2.0":       "Control D / Alternate DNS", "76.76.10.0": "Control D / Alternate DNS",
	"76.76.19.19": "Control D / Alternate DNS", "76.223.122.150": "Control D / Alternate DNS",
	"8.26.56.26": "Comodo Secure DNS", "8.20.247.20": "Comodo Secure DNS",
	"4.2.2.1": "Level3 / Lumen", "4.2.2.2": "Level3 / Lumen", "4.2.2.3": "Level3 / Lumen", "4.2.2.4": "Level3 / Lumen",
}

var ispPTR = []string{"vivo", "telefonica", "gvt", "claro", "netcombo", "virtua", "embratel", "oi.net", "oi.com", "telemar",
	"brasiltelecom", "tim.", "timbrasil", "algar", "ctbc", "brisanet", "copel", "ligga", "sercomtel", "unifique", "desktop",
	"vero", "americanet", "mob", "giga", "sky.com", "nextel", "starlink", "comcast", "verizon", "att.net"}

// DNSClass é um servidor DNS classificado.
type DNSClass struct {
	IP     string `json:"ip"`
	PTR    string `json:"ptr,omitempty"`
	Status string `json:"status"`
	Reason string `json:"reason"`
	Name   string `json:"name,omitempty"` // nome do resolvedor conhecido
}

// ClassifyDNS segue a ordem do original: roteador, rede local, esperado,
// resolvedor conhecido, provedor pelo PTR, desconhecido.
func ClassifyDNS(ip, ptr, gatewayIP string, expected []string) DNSClass {
	c := DNSClass{IP: ip, PTR: ptr, Status: DNSOk}
	addr, err := netip.ParseAddr(ip)
	switch {
	case ip == gatewayIP:
		c.Reason = DNSReasonRouter
	case err == nil && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()):
		c.Reason = DNSReasonLAN
	case slices.Contains(expected, ip):
		c.Reason = DNSReasonExpected
	case knownResolvers[ip] != "":
		c.Reason, c.Name = DNSReasonKnown, knownResolvers[ip]
	default:
		p := strings.ToLower(ptr)
		if p != "" && slices.ContainsFunc(ispPTR, func(s string) bool { return strings.Contains(p, s) }) {
			c.Status, c.Reason = DNSISP, DNSReasonISP
		} else {
			c.Status, c.Reason = DNSUnknown, DNSReasonUnknown
		}
	}
	return c
}

// splitExpected lê routers.expected_dns (IPs separados por vírgula).
func splitExpected(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (e *Engine) applyRouter(ctx context.Context, tx *sql.Tx, agentID, resultID string, observedAt time.Time, rr *proto.RouterResult) error {
	observed := store.FormatTime(observedAt)
	var routerID, netID, expected string
	err := tx.QueryRowContext(ctx, `SELECT r.id, r.network_id, COALESCE(r.expected_dns,'') FROM agent_scopes s
		JOIN routers r ON r.id = s.router_id
		WHERE s.agent_id = ? AND r.gateway_ip = ? ORDER BY s.last_scan_at DESC LIMIT 1`, agentID, rr.GatewayIP).Scan(&routerID, &netID, &expected)
	if errors.Is(err, sql.ErrNoRows) {
		e.log.Warn("ROUTER_RESULT de gateway sem roteador conhecido; registrado sem aplicar", "result_id", resultID, "gateway", rr.GatewayIP)
		return nil
	}
	if err != nil {
		return err
	}
	var last string
	err = tx.QueryRowContext(ctx, `SELECT checked_at FROM router_checks WHERE router_id = ?`, routerID).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if last > observed {
		return nil // chegou fora de ordem (buffer): a verificação mais nova vale
	}
	data, err := json.Marshal(rr)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO router_checks (router_id, network_id, agent_id, result_id, checked_at, data_json)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(router_id) DO UPDATE SET network_id = excluded.network_id, agent_id = excluded.agent_id,
		result_id = excluded.result_id, checked_at = excluded.checked_at, data_json = excluded.data_json`,
		routerID, netID, agentID, resultID, observed, string(data)); err != nil {
		return err
	}
	var gwDevice string
	err = tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE router_id = ? AND is_gateway = 1 AND merged_into IS NULL
		ORDER BY last_seen_at DESC LIMIT 1`, routerID).Scan(&gwDevice)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	now := e.nowStr()

	// upnp_map: só conta como verificado o que foi lido até o fim.
	if rr.MapsDone || len(rr.Maps) > 0 {
		open := map[string]*findingSpec{}
		for _, m := range rr.Maps {
			if !m.Enabled {
				continue
			}
			sev := "medium"
			if slices.Contains(riskyInternalPorts, m.InternalPort) {
				sev = "high"
			}
			open[m.Protocol+" "+strconv.Itoa(m.ExternalPort)] = &findingSpec{Severity: sev, Confidence: "certain", Source: "router",
				Detail: map[string]any{"external_port": m.ExternalPort, "protocol": m.Protocol, "internal_client": m.InternalClient,
					"internal_port": m.InternalPort, "description": m.Description, "remote_host": m.RemoteHost}}
		}
		if err := syncTargets(ctx, tx, netID, gwDevice, RuleUPnPMap, open, rr.MapsDone, now); err != nil {
			return err
		}
	}
	// dns_unknown: o DNS vem do resolv.conf do host do agente. Num host em
	// DHCP é o que o roteador entrega; por isso a confiança fica "medium".
	if rr.DNS != nil && len(rr.DNS.Servers) > 0 {
		open := map[string]*findingSpec{}
		for _, s := range rr.DNS.Servers {
			c := ClassifyDNS(s.IP, s.PTR, rr.GatewayIP, splitExpected(expected))
			if c.Status != DNSUnknown {
				continue
			}
			open[s.IP] = &findingSpec{Severity: "medium", Confidence: "medium", Source: "router",
				Detail: map[string]any{"ip": s.IP, "ptr": s.PTR, "dns_source": rr.DNS.Source, "file": rr.DNS.File}}
		}
		if err := syncTargets(ctx, tx, netID, gwDevice, RuleDNSUnknown, open, true, now); err != nil {
			return err
		}
	}
	return nil
}

// syncTargets abre ou atualiza um achado por alvo e, com complete, resolve os
// abertos da mesma regra e aparelho cujo alvo não veio agora.
func syncTargets(ctx context.Context, tx *sql.Tx, networkID, deviceID, rule string, open map[string]*findingSpec,
	complete bool, now string) error {
	for target, spec := range open {
		detail, err := json.Marshal(spec.Detail)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings (network_id, device_id, rule_key, target, severity, confidence,
			source, status, detail_json, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
			ON CONFLICT(network_id, COALESCE(device_id, ''), rule_key, target) DO UPDATE SET severity = excluded.severity,
			confidence = excluded.confidence, source = excluded.source, detail_json = excluded.detail_json,
			status = 'open', last_seen_at = excluded.last_seen_at, resolved_at = NULL`,
			networkID, nullStr(deviceID), rule, target, spec.Severity, spec.Confidence, spec.Source, string(detail), now, now); err != nil {
			return fmt.Errorf("achado %s %s: %w", rule, target, err)
		}
	}
	if !complete {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, target FROM findings WHERE network_id = ? AND COALESCE(device_id,'') = ?
		AND rule_key = ? AND status = 'open'`, networkID, deviceID, rule)
	if err != nil {
		return err
	}
	var gone []int64
	for rows.Next() {
		var id int64
		var target string
		if err := rows.Scan(&id, &target); err != nil {
			_ = rows.Close()
			return err
		}
		if open[target] == nil {
			gone = append(gone, id)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?`, now, id); err != nil {
			return err
		}
	}
	return nil
}

// RouterInfo é a última verificação de um roteador da rede.
type RouterInfo struct {
	RouterID  string `json:"router_id"`
	GatewayIP string `json:"gateway_ip,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	// GatewayDeviceID é o aparelho do gateway (os achados ficam nele).
	GatewayDeviceID string   `json:"gateway_device_id,omitempty"`
	ExpectedDNS     []string `json:"expected_dns"`
	// Sem verificação ainda: CheckedAt vazio e Result nil.
	CheckedAt string              `json:"checked_at,omitempty"`
	AgentID   string              `json:"agent_id,omitempty"`
	Result    *proto.RouterResult `json:"result,omitempty"`
	DNS       []DNSClass          `json:"dns"`
	// ClientNames: nome dos aparelhos que pediram regras UPnP, por IP.
	ClientNames map[string]string `json:"client_names,omitempty"`
	// GatewayName: nome de exibição do aparelho do gateway (vazio = sem nome).
	GatewayName string `json:"gateway_name,omitempty"`
	// Manual: itens conferidos à mão no painel do roteador (WPS desligado,
	// Wi-Fi em WPA2/WPA3), com a hora em que o técnico marcou; vazio = não.
	Manual map[string]string `json:"manual"`
	// Firmware: modelo e versão digitados pelo técnico (nil = nada).
	Firmware *RouterFirmware `json:"firmware,omitempty"`
	// Vulns: último cruzamento do firmware com CVE/KEV (fwvuln.Result).
	Vulns json.RawMessage `json:"vulns,omitempty"`
	// VulnsRunning: busca de falhas em andamento (preenchido pela API).
	VulnsRunning bool `json:"vulns_running"`
}

// RouterInfos lista os roteadores da rede com a última verificação.
func (e *Engine) RouterInfos(ctx context.Context, networkID string) ([]RouterInfo, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT r.id, COALESCE(r.gateway_ip,''), COALESCE(r.nickname,''), COALESCE(r.expected_dns,''),
		COALESCE(c.checked_at,''), COALESCE(c.agent_id,''), COALESCE(c.data_json,''),
		COALESCE((SELECT d.id FROM devices d WHERE d.router_id = r.id AND d.is_gateway = 1 AND d.merged_into IS NULL
			ORDER BY d.last_seen_at DESC LIMIT 1), '')
		FROM routers r LEFT JOIN router_checks c ON c.router_id = r.id
		WHERE r.network_id = ? ORDER BY r.created_at, r.id`, networkID)
	if err != nil {
		return nil, err
	}
	out := []RouterInfo{}
	for rows.Next() {
		var ri RouterInfo
		var expected, data string
		if err := rows.Scan(&ri.RouterID, &ri.GatewayIP, &ri.Nickname, &expected, &ri.CheckedAt, &ri.AgentID, &data,
			&ri.GatewayDeviceID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ri.ExpectedDNS = splitExpected(expected)
		if ri.ExpectedDNS == nil {
			ri.ExpectedDNS = []string{}
		}
		ri.DNS = []DNSClass{}
		if data != "" {
			var rr proto.RouterResult
			if err := json.Unmarshal([]byte(data), &rr); err == nil {
				ri.Result = &rr
				if rr.DNS != nil {
					for _, s := range rr.DNS.Servers {
						ri.DNS = append(ri.DNS, ClassifyDNS(s.IP, s.PTR, rr.GatewayIP, ri.ExpectedDNS))
					}
				}
			}
		}
		out = append(out, ri)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Manual = map[string]string{}
		for _, item := range RouterManualItems {
			var at string
			err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, manualKey(out[i].RouterID, item)).Scan(&at)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
			out[i].Manual[item] = at
		}
		if out[i].Firmware, err = e.RouterFirmwareOf(ctx, out[i].RouterID); err != nil {
			return nil, err
		}
		if out[i].Vulns, err = e.routerVulns(ctx, out[i].RouterID); err != nil {
			return nil, err
		}
		names, err := e.namesByIP(ctx, out[i].RouterID)
		if err != nil {
			return nil, err
		}
		out[i].GatewayName = names[out[i].GatewayIP]
		if out[i].Result == nil {
			continue
		}
		for _, m := range out[i].Result.Maps {
			if n := names[m.InternalClient]; n != "" {
				if out[i].ClientNames == nil {
					out[i].ClientNames = map[string]string{}
				}
				out[i].ClientNames[m.InternalClient] = n
			}
		}
	}
	return out, nil
}

// namesByIP: nome de exibição dos aparelhos do roteador, por IP atual.
func (e *Engine) namesByIP(ctx context.Context, routerID string) (map[string]string, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT a.ip, COALESCE(NULLIF(d.custom_name,''), NULLIF(d.detected_name,''),
		NULLIF(d.detected_hostname,''), NULLIF(d.detected_netbios,''), '') FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id
		WHERE d.router_id = ? AND d.merged_into IS NULL ORDER BY a.main`, routerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var ip, name string
		if err := rows.Scan(&ip, &name); err != nil {
			return nil, err
		}
		if ip != "" && name != "" {
			out[ip] = name
		}
	}
	return out, rows.Err()
}

// RouterTarget é um roteador da rede com gateway conhecido e o agente
// conectado mais recente que o cobre.
type RouterTarget struct {
	RouterID  string
	GatewayIP string
	AgentIDs  []string // agentes que cobrem o roteador, do escopo mais recente para o mais antigo
}

// RouterTargets lista os roteadores da rede que têm gateway IP (sem gateway
// não há o que verificar). routerID vazio = todos.
func (e *Engine) RouterTargets(ctx context.Context, networkID, routerID string) ([]RouterTarget, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT r.id, r.gateway_ip, s.agent_id FROM routers r
		JOIN agent_scopes s ON s.router_id = r.id
		WHERE r.network_id = ? AND COALESCE(r.gateway_ip,'') <> '' AND (? = '' OR r.id = ?)
		ORDER BY r.created_at, r.id, s.last_scan_at DESC`, networkID, routerID, routerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RouterTarget
	for rows.Next() {
		var id, gw, agent string
		if err := rows.Scan(&id, &gw, &agent); err != nil {
			return nil, err
		}
		if n := len(out); n > 0 && out[n-1].RouterID == id {
			out[n-1].AgentIDs = append(out[n-1].AgentIDs, agent)
			continue
		}
		out = append(out, RouterTarget{RouterID: id, GatewayIP: gw, AgentIDs: []string{agent}})
	}
	return out, rows.Err()
}

// Itens que o técnico confere à mão no painel do roteador (a rede não deixa
// ler WPS nem a criptografia do Wi-Fi).
const (
	RouterManualWPS = "wps"
	RouterManualWPA = "wpa"
)

// RouterManualItems lista os itens de conferência manual.
var RouterManualItems = []string{RouterManualWPS, RouterManualWPA}

func manualKey(routerID, item string) string { return "router_" + item + "." + routerID }

// ErrRouterNotFound: o roteador não existe nesta rede.
var ErrRouterNotFound = errors.New("roteador não encontrado nesta rede")

// ErrBadIP: IP inválido na lista de DNS esperados.
var ErrBadIP = errors.New("IP inválido")

func (e *Engine) routerOf(ctx context.Context, networkID, routerID string) error {
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM routers WHERE id = ? AND network_id = ?`, routerID, networkID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrRouterNotFound
	}
	return nil
}

// SetRouterManual marca (ou desmarca) um item conferido à mão no painel.
func (e *Engine) SetRouterManual(ctx context.Context, networkID, routerID, item string, checked bool) (string, error) {
	if !slices.Contains(RouterManualItems, item) {
		return "", fmt.Errorf("item desconhecido: %q", item)
	}
	if err := e.routerOf(ctx, networkID, routerID); err != nil {
		return "", err
	}
	at := ""
	if checked {
		at = e.nowStr()
	}
	_, err := e.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		manualKey(routerID, item), at)
	return at, err
}

// AddExpectedDNS acrescenta IPs à lista de DNS esperados do roteador ("Marcar
// como esperado") e já resolve os achados dns_unknown desses IPs: a
// classificação deles passa a ser "esperado pelo técnico".
func (e *Engine) AddExpectedDNS(ctx context.Context, networkID, routerID string, ips []string) ([]string, error) {
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() {
			return nil, fmt.Errorf("%w: %q", ErrBadIP, ip)
		}
	}
	if err := e.routerOf(ctx, networkID, routerID); err != nil {
		return nil, err
	}
	var list []string
	now := e.nowStr()
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		var cur string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(expected_dns,'') FROM routers WHERE id = ?`, routerID).Scan(&cur); err != nil {
			return err
		}
		list = splitExpected(cur)
		for _, ip := range ips {
			if !slices.Contains(list, ip) {
				list = append(list, ip)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE routers SET expected_dns = ? WHERE id = ?`, strings.Join(list, ","), routerID); err != nil {
			return err
		}
		for _, ip := range ips {
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = ?
				WHERE network_id = ? AND rule_key = ? AND target = ? AND status = 'open'
				AND device_id IN (SELECT id FROM devices WHERE router_id = ?)`, now, networkID, RuleDNSUnknown, ip, routerID); err != nil {
				return err
			}
		}
		return nil
	})
	return list, err
}
