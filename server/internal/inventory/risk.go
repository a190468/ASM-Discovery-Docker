package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Centro de Riscos (RISK_RESULT e Shodan InternetDB), regras do RiskChecker
// da v0.8.5 (/mnt/project-files/xojo-v085/riscos.md). O agente manda os
// fatos; aqui ficam gravidade, confiança e a regra de "verificado": achado
// aberto cuja checagem rodou até o fim e não o achou de novo é resolvido; o
// que não rodou (aparelho dormindo, sem internet) não muda.

// Regras do Centro de Riscos.
const (
	RuleTelnet      = "telnet"
	RuleFTP         = "ftp"
	RuleADB         = "adb"
	RuleSMB1        = "smb1"
	RuleHTTPAdmin   = "http_admin"
	RuleTLSOld      = "tls_old"
	RuleCertExpired = "cert_expired"
	RuleSNMPPublic  = "snmp_public"
	RuleUPnPIGD     = "upnp_igd"
	RuleInetPort    = "inet_port"
	RuleInetVulns   = "inet_vulns"
	RuleInetTag     = "inet_tag"
)

// Portas que disparam cada checagem (RiskChecker.Start).
var (
	riskHTTPPorts = []int{80, 81, 8000, 8008, 8080, 8081, 8088, 8090, 8888, 5000, 9000, 10000}
	riskTLSPorts  = []int{443, 8443, 9443, 5001}
	// Portas que nunca deveriam estar abertas para a internet numa casa.
	riskyInternetPorts = []int{21, 23, 135, 139, 445, 1900, 2323, 3306, 3389, 5432, 5555, 5900, 6379, 7547, 8291, 9100,
		27017, 37215, 52869}
	loginWords = []string{"login", "log in", "senha", "password", "admin", "router", "roteador", "gateway", "configura",
		"management", "web ui"}
)

// RiskTasks monta as checagens de um agente a partir das portas abertas dos
// aparelhos que ele cobre: só os presentes, com IP privado IPv4, fora o
// próprio agente. O gateway sempre recebe upnp_igd.
func (e *Engine) RiskTasks(ctx context.Context, agentID string) (tasks []proto.RiskTask, devices int, err error) {
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, a.ip, d.is_gateway, COALESCE(p.proto,''), COALESCE(p.port,0)
		FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id LEFT JOIN port_states p ON p.device_id = d.id AND p.state IN ('open','miss1')
		WHERE d.merged_into IS NULL AND d.presence_state <> 'absent'
		AND d.router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?) AND `+notAgent+`
		ORDER BY a.ip, d.id, p.proto, p.port`, agentID)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	type dev struct {
		id, ip  string
		gateway bool
		tcp     []int
		udp     []int
	}
	var order []string
	devs := map[string]*dev{}
	for rows.Next() {
		var id, ip, pr string
		var gw bool
		var port int
		if err := rows.Scan(&id, &ip, &gw, &pr, &port); err != nil {
			return nil, 0, err
		}
		d := devs[id+"|"+ip]
		if d == nil {
			a, err := netip.ParseAddr(ip)
			if err != nil || !a.Is4() || !a.IsPrivate() {
				continue
			}
			d = &dev{id: id, ip: ip, gateway: gw}
			devs[id+"|"+ip] = d
			order = append(order, id+"|"+ip)
		}
		switch pr {
		case "tcp":
			d.tcp = append(d.tcp, port)
		case "udp":
			d.udp = append(d.udp, port)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	withTask := map[string]bool{}
	for _, k := range order {
		d := devs[k]
		before := len(tasks)
		add := func(check string, port int) {
			tasks = append(tasks, proto.RiskTask{IP: d.ip, Check: check, Port: port})
		}
		for _, p := range d.tcp {
			switch p {
			case 23, 2323:
				add(proto.RiskCheckTelnet, p)
			case 21:
				add(proto.RiskCheckFTP, p)
			case 5555:
				add(proto.RiskCheckADB, p)
			case 445:
				add(proto.RiskCheckSMB1, p)
			}
			if slices.Contains(riskHTTPPorts, p) {
				add(proto.RiskCheckHTTPAdmin, p)
			}
			if slices.Contains(riskTLSPorts, p) {
				add(proto.RiskCheckTLS, p)
			}
		}
		if slices.Contains(d.udp, 161) {
			add(proto.RiskCheckSNMPPublic, 161)
		}
		if slices.Contains(d.udp, 1900) || d.gateway {
			add(proto.RiskCheckUPnPIGD, 1900)
		}
		if len(tasks) > before {
			withTask[d.id] = true
		}
	}
	return tasks, len(withTask), nil
}

// found é um achado desta rodada.
type found struct {
	device, rule, target string
	spec                 findingSpec
}

// ranKey: aparelho|regra|alvo, ou aparelho|regra|* para todos os alvos.
func ranKey(device, rule, target string) string { return device + "|" + rule + "|" + target }

// RiskRun resume a última verificação de uma rede (settings risk_run.<rede>).
type RiskRun struct {
	At       string `json:"at"`
	Devices  int    `json:"devices"`
	Checks   int    `json:"checks"`
	New      int    `json:"new"`
	Resolved int    `json:"resolved"`
	Skipped  int    `json:"skipped,omitempty"`
}

func riskRunKey(networkID string) string { return "risk_run." + networkID }
func inetKey(networkID string) string    { return "inet_last." + networkID }
func consentKey(networkID string) string { return "inet_consent." + networkID }

func sev(original string) string {
	switch original {
	case "alta":
		return "high"
	case "media":
		return "medium"
	case "baixa":
		return "low"
	}
	return original
}

// conf traduz a confiança do original (certa, alta, media, baixa).
func conf(original string) string {
	switch original {
	case "certa":
		return "certain"
	case "alta":
		return "high"
	case "media":
		return "medium"
	case "baixa":
		return "low"
	}
	return original
}

// evalRisk aplica as regras da v0.8.5 aos fatos de uma checagem.
func evalRisk(device string, t proto.RiskTaskResult, now time.Time) (out []found, ran []string) {
	port := strconv.Itoa(t.Port)
	mk := func(rule, target, severity, confidence string, detail map[string]any) found {
		return found{device: device, rule: rule, target: target,
			spec: findingSpec{Severity: sev(severity), Confidence: conf(confidence), Source: "config", Detail: detail}}
	}
	switch t.Check {
	case proto.RiskCheckTelnet, proto.RiskCheckFTP, proto.RiskCheckADB, proto.RiskCheckSMB1, proto.RiskCheckHTTPAdmin:
		if !t.Reached {
			return nil, nil
		}
		ran = []string{ranKey(device, t.Check, port)}
		if !t.Connected {
			return nil, ran
		}
		detail := map[string]any{"port": t.Port}
		if t.Banner != "" {
			detail["banner"] = t.Banner
		}
		switch t.Check {
		case proto.RiskCheckTelnet:
			out = append(out, mk(RuleTelnet, port, "alta", "certa", detail))
		case proto.RiskCheckFTP:
			c := "alta"
			if strings.HasPrefix(t.Banner, "220") {
				c = "certa"
			}
			out = append(out, mk(RuleFTP, port, "media", c, detail))
		case proto.RiskCheckADB:
			out = append(out, mk(RuleADB, port, "alta", "media", detail))
		case proto.RiskCheckSMB1:
			if t.SMB1 {
				out = append(out, mk(RuleSMB1, port, "alta", "certa", detail))
			}
		case proto.RiskCheckHTTPAdmin:
			if f, ok := evalHTTP(device, t, mk); ok {
				out = append(out, f)
			}
		}
	case proto.RiskCheckTLS:
		if t.TLS == nil {
			return nil, nil
		}
		if t.TLS.NotAfter > 0 {
			ran = append(ran, ranKey(device, RuleCertExpired, port))
			if t.TLS.NotAfter < now.UnixMilli() {
				out = append(out, mk(RuleCertExpired, port, "baixa", "certa", map[string]any{"port": t.Port,
					"not_after": time.UnixMilli(t.TLS.NotAfter).UTC().Format(time.RFC3339), "issuer": t.TLS.Issuer}))
			}
		}
		if t.TLS.TLS10Tested {
			ran = append(ran, ranKey(device, RuleTLSOld, port))
			if t.TLS.TLS10 && t.TLS.TLS10Cipher != "" {
				out = append(out, mk(RuleTLSOld, port, "baixa", "certa", map[string]any{"port": t.Port, "cipher": t.TLS.TLS10Cipher}))
			}
		}
	case proto.RiskCheckSNMPPublic:
		if !t.Reached {
			return nil, nil
		}
		ran = []string{ranKey(device, RuleSNMPPublic, "")}
		if t.SNMPReply {
			out = append(out, mk(RuleSNMPPublic, "", "media", "certa", map[string]any{"descr": t.SNMPDescr}))
		}
	case proto.RiskCheckUPnPIGD:
		if !t.Reached {
			return nil, nil
		}
		ran = []string{ranKey(device, RuleUPnPIGD, "")}
		if u := t.UPnP; u != nil && (u.IGD || u.OK200) {
			c := "alta"
			if u.IGD {
				c = "certa"
			}
			out = append(out, mk(RuleUPnPIGD, "", "media", c, map[string]any{"server": u.Server}))
		}
	}
	return out, ran
}

// evalHTTP: painel em HTTP conta quando pede senha (WWW-Authenticate ou campo
// de senha) ou o título parece de login. Redirecionamento para https não conta.
func evalHTTP(device string, t proto.RiskTaskResult, mk func(rule, target, severity, confidence string, d map[string]any) found) (found, bool) {
	h := t.HTTP
	if h == nil || !strings.HasPrefix(strings.ToLower(h.StatusLine), "http/") {
		return found{}, false
	}
	if h.Status >= 300 && h.Status < 400 && strings.HasPrefix(strings.ToLower(h.Location), "https") {
		return found{}, false
	}
	detail := map[string]any{"port": t.Port, "status_line": h.StatusLine, "url": "http://" + t.IP + portSuffix(t.Port) + "/"}
	if h.Title != "" {
		detail["title"] = h.Title
	}
	var c string
	switch {
	case h.WWWAuth != "":
		c, detail["reason"], detail["www_authenticate"] = "alta", "www_authenticate", h.WWWAuth
	case h.PasswordField:
		c, detail["reason"] = "alta", "password_field"
	case slices.ContainsFunc(loginWords, func(w string) bool { return strings.Contains(strings.ToLower(h.Title), w) }):
		c, detail["reason"] = "media", "title"
	default:
		return found{}, false
	}
	return mk(RuleHTTPAdmin, strconv.Itoa(t.Port), "media", c, detail), true
}

func portSuffix(p int) string {
	if p == 80 {
		return ""
	}
	return ":" + strconv.Itoa(p)
}

func (e *Engine) applyRisk(ctx context.Context, tx *sql.Tx, agentID string, observedAt time.Time, rr *proto.RiskResult) error {
	var netID string
	if err := tx.QueryRowContext(ctx, `SELECT network_id FROM agents WHERE id = ?`, agentID).Scan(&netID); err != nil {
		return err
	}
	// IP → aparelho, nos roteadores que o agente cobre.
	byIP := map[string]string{}
	rows, err := tx.QueryContext(ctx, `SELECT d.id, a.ip FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id
		WHERE d.merged_into IS NULL AND d.router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?)
		ORDER BY a.main, d.last_seen_at`, agentID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, ip string
		if err := rows.Scan(&id, &ip); err != nil {
			_ = rows.Close()
			return err
		}
		byIP[ip] = id
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var all []found
	ran := map[string]bool{}
	devices := map[string]bool{}
	for _, t := range rr.Tasks {
		dev := byIP[t.IP]
		if dev == "" {
			continue
		}
		devices[dev] = true
		f, r := evalRisk(dev, t, observedAt)
		all = append(all, f...)
		for _, k := range r {
			ran[k] = true
		}
	}
	now := e.nowStr()
	newN, resolvedN, err := saveFindings(ctx, tx, netID, all, ran, func(device string) bool { return device != "" }, now)
	if err != nil {
		return err
	}
	run := RiskRun{At: store.FormatTime(observedAt), Devices: len(devices), Checks: len(rr.Tasks), New: newN,
		Resolved: resolvedN, Skipped: len(rr.Skipped)}
	if err := setJSON(ctx, tx, riskRunKey(netID), run); err != nil {
		return err
	}
	if p := rr.PublicIP; p != nil && p.Status != proto.PublicIPNotRequested && p.Status != proto.PublicIPOK {
		// Sem IP público (erro ou política local): a internet não foi consultada.
		status := "error"
		if p.Status == proto.PublicIPDisabled {
			status = "disabled"
		}
		return setJSON(ctx, tx, inetKey(netID), InternetState{Status: status, Detail: p.Error, At: now})
	}
	return nil
}

// saveFindings grava os achados da rodada e resolve os abertos cuja checagem
// rodou (ran) e não os achou. scope limita quais achados abertos a rodada
// pode resolver (ex.: só os de aparelho, só os da internet).
func saveFindings(ctx context.Context, tx *sql.Tx, networkID string, all []found, ran map[string]bool,
	scope func(device string) bool, now string) (newN, resolvedN int, err error) {
	seen := map[string]bool{}
	for _, f := range all {
		seen[ranKey(f.device, f.rule, f.target)] = true
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE network_id = ? AND COALESCE(device_id,'') = ?
			AND rule_key = ? AND target = ?`, networkID, f.device, f.rule, f.target).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && status != "open") {
			newN++
		} else if err != nil {
			return 0, 0, err
		}
		if err := syncTargets(ctx, tx, networkID, f.device, f.rule, map[string]*findingSpec{f.target: &f.spec}, false, now); err != nil {
			return 0, 0, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(device_id,''), rule_key, target FROM findings
		WHERE network_id = ? AND status = 'open'`, networkID)
	if err != nil {
		return 0, 0, err
	}
	var gone []int64
	for rows.Next() {
		var id int64
		var dev, rule, target string
		if err := rows.Scan(&id, &dev, &rule, &target); err != nil {
			_ = rows.Close()
			return 0, 0, err
		}
		k := ranKey(dev, rule, target)
		if scope(dev) && (ran[k] || ran[ranKey(dev, rule, "*")]) && !seen[k] {
			gone = append(gone, id)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, 0, err
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?`, now, id); err != nil {
			return 0, 0, err
		}
	}
	return newN, len(gone), nil
}

func setJSON(ctx context.Context, tx *sql.Tx, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, string(b))
	return err
}

func (e *Engine) getJSON(ctx context.Context, key string, v any) (bool, error) {
	var raw string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// InternetDB é a resposta do Shodan InternetDB (internetdb.shodan.io/<ip>).
type InternetDB struct {
	Ports []int    `json:"ports"`
	Vulns []string `json:"vulns"`
	Tags  []string `json:"tags"`
}

// InternetState é o estado da última consulta à internet da rede.
type InternetState struct {
	// Status: ok, clean (Shodan não viu nada), error, disabled (política
	// local do agente).
	Status string `json:"status"`
	IP     string `json:"ip,omitempty"`
	Detail string `json:"detail,omitempty"`
	Ports  []int  `json:"ports,omitempty"`
	At     string `json:"at"`
}

// ApplyInternet grava o resultado do InternetDB para o IP público da rede.
// httpStatus 404 = o Shodan não viu nada aberto (limpo). Outro status ou err
// = erro, sem mexer nos achados.
func (e *Engine) ApplyInternet(ctx context.Context, networkID, ip string, httpStatus int, db *InternetDB, fetchErr string) error {
	now := e.nowStr()
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		st := InternetState{IP: ip, At: now}
		switch {
		case fetchErr != "":
			st.Status, st.Detail = "error", fetchErr
			return setJSON(ctx, tx, inetKey(networkID), st)
		case httpStatus == 404:
			st.Status, db = "clean", &InternetDB{}
		case httpStatus != 200 || db == nil:
			st.Status, st.Detail = "error", "InternetDB HTTP "+strconv.Itoa(httpStatus)
			return setJSON(ctx, tx, inetKey(networkID), st)
		default:
			st.Status, st.Ports = "ok", db.Ports
		}
		ran := map[string]bool{ranKey("", RuleInetPort, "*"): true, ranKey("", RuleInetVulns, "*"): true, ranKey("", RuleInetTag, "*"): true}
		var all []found
		mk := func(rule, target, severity, confidence string, detail map[string]any) {
			all = append(all, found{rule: rule, target: target,
				spec: findingSpec{Severity: sev(severity), Confidence: conf(confidence), Source: "internet", Detail: detail}})
		}
		for _, p := range db.Ports {
			s := "media"
			if slices.Contains(riskyInternetPorts, p) {
				s = "alta"
			}
			mk(RuleInetPort, strconv.Itoa(p), s, "media", map[string]any{"port": p, "ip": ip})
		}
		if len(db.Vulns) > 0 {
			// KEV: CVEs que a CISA confirma que atacantes já usam vão para a
			// frente da lista e deixam o achado alto.
			var kev, rest []string
			for _, v := range db.Vulns {
				if e.kevAdded(strings.ToUpper(v)) != "" {
					kev = append(kev, v)
				} else {
					rest = append(rest, v)
				}
			}
			vulns := append(append([]string{}, kev...), rest...)
			d := map[string]any{"count": len(db.Vulns), "vulns": vulns[:min(8, len(vulns))], "ip": ip}
			s := "media"
			if len(kev) > 0 {
				s, d["kev"] = "alta", kev[:min(8, len(kev))]
				d["kev_count"] = len(kev)
			}
			mk(RuleInetVulns, "", s, "baixa", d)
		}
		for _, tg := range db.Tags {
			tl := strings.ToLower(tg)
			if strings.Contains(tl, "compromised") || strings.Contains(tl, "malware") || strings.Contains(tl, "botnet") ||
				tl == "c2" || strings.Contains(tl, "doublepulsar") {
				mk(RuleInetTag, tg, "alta", "media", map[string]any{"tag": tg, "ip": ip})
			}
		}
		if _, _, err := saveFindings(ctx, tx, networkID, all, ran, func(device string) bool { return device == "" }, now); err != nil {
			return err
		}
		if err := setJSON(ctx, tx, inetKey(networkID), st); err != nil {
			return err
		}
		return e.saveKPISnapshot(ctx, tx, networkID)
	})
}

// InternetConsent devolve o consentimento da rede para consultar a internet
// ("1" sim, "0" não, "" ainda não perguntado; inet_consent do original).
func (e *Engine) InternetConsent(ctx context.Context, networkID string) (string, error) {
	var v string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, consentKey(networkID)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetInternetConsent grava o consentimento.
func (e *Engine) SetInternetConsent(ctx context.Context, networkID string, yes bool) error {
	v := "0"
	if yes {
		v = "1"
	}
	_, err := e.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, consentKey(networkID), v)
	return err
}

// RiskFinding é um achado aberto com o aparelho, para a tela.
type RiskFinding struct {
	Finding
	DeviceName string `json:"device_name,omitempty"`
	DeviceIP   string `json:"device_ip,omitempty"`
	LastSeen   string `json:"last_seen_at"`
}

// RiskView é o conteúdo da tela "Riscos da rede".
type RiskView struct {
	LastRun  *RiskRun       `json:"last_run,omitempty"`
	Counts   map[string]int `json:"counts"` // high, medium, low, inet_ports
	Consent  string         `json:"internet_consent"`
	Internet *InternetState `json:"internet,omitempty"`
	Findings []RiskFinding  `json:"findings"`
}

// Risks monta a tela da rede: achados abertos do mais grave para o menos.
func (e *Engine) Risks(ctx context.Context, networkID string) (*RiskView, error) {
	v := &RiskView{Counts: map[string]int{"high": 0, "medium": 0, "low": 0, "inet_ports": 0}, Findings: []RiskFinding{}}
	var run RiskRun
	if ok, err := e.getJSON(ctx, riskRunKey(networkID), &run); err != nil {
		return nil, err
	} else if ok {
		v.LastRun = &run
	}
	var inet InternetState
	if ok, err := e.getJSON(ctx, inetKey(networkID), &inet); err != nil {
		return nil, err
	} else if ok {
		v.Internet = &inet
	}
	var err error
	if v.Consent, err = e.InternetConsent(ctx, networkID); err != nil {
		return nil, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT f.id, COALESCE(f.device_id,''), f.rule_key, f.target, f.severity, f.confidence,
		f.source, f.status, COALESCE(f.detail_json,''), f.first_seen_at, f.last_seen_at,
		COALESCE(NULLIF(d.custom_name,''), NULLIF(d.detected_name,''), NULLIF(d.detected_hostname,''), NULLIF(d.vendor,''), d.current_ip, ''),
		COALESCE(d.current_ip,'')
		FROM findings f LEFT JOIN devices d ON d.id = f.device_id
		WHERE f.network_id = ? AND f.status = 'open'
		ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, f.source, 12, f.target`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var f RiskFinding
		var detail string
		if err := rows.Scan(&f.ID, &f.DeviceID, &f.RuleKey, &f.Target, &f.Severity, &f.Confidence, &f.Source, &f.Status, &detail,
			&f.FirstSeen, &f.LastSeen, &f.DeviceName, &f.DeviceIP); err != nil {
			return nil, err
		}
		if detail != "" {
			_ = json.Unmarshal([]byte(detail), &f.Detail)
		}
		if _, ok := v.Counts[f.Severity]; ok {
			v.Counts[f.Severity]++
		}
		if f.RuleKey == RuleInetPort {
			v.Counts["inet_ports"]++
		}
		v.Findings = append(v.Findings, f)
	}
	return v, rows.Err()
}
