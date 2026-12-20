package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Guia do técnico (GuideState + GuideTexts + GuideWindow.Conclude da v0.8.5,
// extração em /mnt/project-files/xojo-v085/guia.md): 6 etapas com pular e
// retomar com motivo, 10 critérios recalculados a cada abertura e a conclusão
// válida por 30 dias. Os textos saem prontos em PT e EN, porque a foto tirada
// na conclusão (guide_runs.snapshot_json) é o que o relatório A4 imprime, nos
// dois idiomas, sem recalcular nada.

// GuideValidDays é a validade de uma verificação concluída (kValidDays).
const GuideValidDays = 30

// GuideSteps é o número de etapas.
const GuideSteps = 6

// Estados de um critério (no original: 1 ok, 0 pendente, 2 sem como medir).
const (
	CritOK      = "ok"
	CritPending = "pending"
	CritConfirm = "confirm"
)

// Cores das linhas do quadro "Agora nesta rede" (g| o| r| -| do original).
const (
	LineGreen  = "green"
	LineOrange = "orange"
	LineRed    = "red"
	LineGrey   = "grey"
)

// GuideMaxText limita motivos e textos livres do Guia.
const GuideMaxText = 300

// ErrGuideReason: concluir com pendência ou pular sem motivo.
var ErrGuideReason = errors.New("motivo obrigatório")

// ErrGuideStep: etapa fora de 1..5 (a 6 não se pula) ou já ok.
var ErrGuideStep = errors.New("etapa inválida")

// Text é um texto nos dois idiomas da interface.
type Text struct {
	PT string `json:"pt"`
	EN string `json:"en"`
}

func tx(pt, en string) Text { return Text{PT: pt, EN: en} }

func (t Text) plus(o Text) Text { return Text{PT: t.PT + o.PT, EN: t.EN + o.EN} }

func join(sep string, ts ...Text) Text {
	var out Text
	first := true
	for _, t := range ts {
		if t.PT == "" && t.EN == "" {
			continue
		}
		if !first {
			out = out.plus(tx(sep, sep))
		}
		out, first = out.plus(t), false
	}
	return out
}

// qty: "1 aparelho online" / "3 aparelhos online".
func qty(n int, sPT, pPT, sEN, pEN string) Text {
	s := strconv.Itoa(n) + " "
	if n == 1 {
		return tx(s+sPT, s+sEN)
	}
	return tx(s+pPT, s+pEN)
}

// GuideLine é uma linha do quadro "Agora nesta rede".
type GuideLine struct {
	Color string `json:"color"`
	Text  Text   `json:"text"`
}

// GuideSkip é uma etapa pulada com motivo.
type GuideSkip struct {
	Reason string `json:"reason"`
	By     string `json:"by,omitempty"`
	At     string `json:"at"`
}

// GuideStep é uma das 6 etapas.
type GuideStep struct {
	N        int         `json:"n"`
	Key      string      `json:"key"` // discover | identify | ports | risks | claude | network_ok
	OK       bool        `json:"ok"`
	Optional bool        `json:"optional,omitempty"`
	Skip     *GuideSkip  `json:"skip,omitempty"`
	Live     []GuideLine `json:"live"`
}

// GuideCriterion é um dos 10 critérios da etapa 6.
type GuideCriterion struct {
	Key    string `json:"key"`
	State  string `json:"state"` // ok | pending | confirm
	Title  Text   `json:"title"`
	Detail Text   `json:"detail"`
	// Action é a tela que corrige (comparar, mostrar, riscos, varrer,
	// marcar, autorizados, roteador, isolamento).
	Action string `json:"action"`
}

// GuideMark é a confirmação à mão de "senhas de fábrica trocadas".
type GuideMark struct {
	At   string `json:"at"`
	Text string `json:"text"`
	By   string `json:"by,omitempty"`
}

// GuideEdgeRouter resume o roteador para o relatório (mapa da borda).
type GuideEdgeRouter struct {
	Model     string   `json:"model,omitempty"`
	CheckedAt string   `json:"checked_at"`
	UPnP      string   `json:"upnp"` // off | on | maps
	MapsCount int      `json:"maps_count"`
	Maps      []string `json:"maps,omitempty"` // até 4: "TCP 37777 → Câmera"
	DNS       []string `json:"dns,omitempty"`
	DNSState  string   `json:"dns_state"` // ok | unknown | none
	WPSAt     string   `json:"wps_at,omitempty"`
	WPAAt     string   `json:"wpa_at,omitempty"`
}

// GuideEdgeApproval resume a lista aprovada para o relatório.
type GuideEdgeApproval struct {
	At       string   `json:"at"`
	By       string   `json:"by,omitempty"`
	OutCount int      `json:"out_count"`
	OutNames []string `json:"out_names,omitempty"` // até 6; "(não reconhecido)" vem no código abaixo
	OutUnrec []bool   `json:"out_unrecognized,omitempty"`
}

// GuideEdgeGuest resume a rede de visitantes para o relatório.
type GuideEdgeGuest struct {
	State     string `json:"state"` // leaks | isolated | inconclusive | na | none
	At        string `json:"at,omitempty"`
	From      string `json:"from,omitempty"`
	Subnet    string `json:"subnet,omitempty"`
	Tested    int    `json:"tested,omitempty"`
	Reachable int    `json:"reachable,omitempty"`
	NAReason  string `json:"na_reason,omitempty"`
}

// GuideEdge é a "Borda da rede" do relatório.
type GuideEdge struct {
	Router   *GuideEdgeRouter   `json:"router,omitempty"`
	Approval *GuideEdgeApproval `json:"approval,omitempty"`
	Guest    GuideEdgeGuest     `json:"guest"`
}

// GuideRun é uma verificação concluída.
type GuideRun struct {
	ID         int64  `json:"id"`
	DoneAt     string `json:"done_at"`
	Username   string `json:"username"`
	Technician string `json:"technician,omitempty"`
	Client     string `json:"client,omitempty"`
	OKCount    int    `json:"ok_count"`
	Total      int    `json:"total"`
	Exceptions string `json:"exceptions,omitempty"` // critérios pendentes na conclusão
	Reason     string `json:"reason,omitempty"`     // por que concluiu assim
	DaysSince  int    `json:"days_since"`
	ValidUntil string `json:"valid_until"`
	Expired    bool   `json:"expired"`
}

// Guide é o Guia de uma rede, recalculado agora.
type Guide struct {
	NetworkID   string           `json:"network_id"`
	NetworkName string           `json:"network_name"`
	ComputedAt  string           `json:"computed_at"`
	Steps       []GuideStep      `json:"steps"`
	Criteria    []GuideCriterion `json:"criteria"`
	OKCount     int              `json:"ok_count"`
	DoneSteps   int              `json:"done_steps"` // ok ou puladas (barra verde)
	// FirstPendingDeviceID: 1º aparelho online sem nome ou sem responsável
	// (botão "Mostrar pendente").
	FirstPendingDeviceID string     `json:"first_pending_device_id,omitempty"`
	Mark                 *GuideMark `json:"mark,omitempty"`
	Edge                 GuideEdge  `json:"edge"`
	// Last: última verificação concluída (nil = nunca). Badge: "" sem
	// conclusão, "ok" válida, "expired" com 30 dias ou mais.
	Last      *GuideRun `json:"last,omitempty"`
	Badge     string    `json:"badge"`
	ValidDays int       `json:"valid_days"`
	// ClientHint: último "Cliente / local" digitado nesta rede.
	ClientHint string `json:"client_hint,omitempty"`
}

func guideSkipKey(net string) string   { return "guide_skip." + net }
func guideMarkKey(net string) string   { return "guide_mark_senhas." + net }
func guideClientKey(net string) string { return "guide_client." + net }

// sensitivePorts são as portas da etapa 3 (acesso remoto, compartilhamento,
// bancos de dados), na ordem do original.
var sensitivePorts = []int{22, 23, 2323, 3389, 5900, 5555, 139, 445, 2049, 3306, 5432, 6379}

// dangerousRules são os achados do critério "Sem Telnet, FTP, ADB, SMBv1,
// SNMP public".
var dangerousRules = []string{RuleTelnet, RuleFTP, RuleADB, RuleSMB1, RuleSNMPPublic}

// daysSince: dias inteiros desde a data; -1 se vazia ou inválida (DaysSince).
func (e *Engine) daysSince(iso string) int {
	t, err := store.ParseTime(iso)
	if err != nil {
		return -1
	}
	return max(0, int(math.Floor(e.now().Sub(t).Hours()/24)))
}

// recent: data de até 30 dias atrás.
func (e *Engine) recent(iso string) bool {
	d := e.daysSince(iso)
	return d >= 0 && d <= GuideValidDays
}

// when formata uma data no fuso do servidor, nos dois idiomas.
func (e *Engine) when(iso string) Text {
	t, err := store.ParseTime(iso)
	if err != nil {
		return Text{}
	}
	t = t.In(e.loc)
	return tx(t.Format("02/01/2006 15:04"), t.Format("Jan 2, 2006 15:04"))
}

type guideStats struct {
	scanAt, portRunAt       string
	portRuns                int
	online, unnamed         int
	noOwner, unprobed       int
	firstPending, sensitive string
	dangerous               int
	high, medium            int
	inetPorts               int
}

func (e *Engine) guideStats(ctx context.Context, net string) (guideStats, error) {
	var s guideStats
	err := e.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(s.observed_at),'') FROM scans s JOIN routers r ON r.id = s.router_id
		WHERE r.network_id = ?`, net).Scan(&s.scanAt)
	if err != nil {
		return s, err
	}
	// Sondagem: aparelhos da rede que já tiveram as portas conferidas.
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(d.ports_checked_at),'') FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.ports_checked_at IS NOT NULL`, net).Scan(&s.portRuns, &s.portRunAt); err != nil {
		return s, err
	}
	// "Online" = não mesclado e presente (novo ou online); o próprio agente
	// não conta (como "Este Mac" nos autorizados).
	online := `r.network_id = ? AND d.merged_into IS NULL AND d.presence_state IN ('new','online') AND ` + notAgent
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN COALESCE(d.custom_name,'') = '' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN COALESCE(d.owner,'') = '' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN d.ports_checked_at IS NULL OR d.ports_checked_ip IS NOT d.current_ip THEN 1 ELSE 0 END), 0)
		FROM devices d JOIN routers r ON r.id = d.router_id WHERE `+online, net).
		Scan(&s.online, &s.unnamed, &s.noOwner, &s.unprobed); err != nil {
		return s, err
	}
	err = e.db.QueryRowContext(ctx, `SELECT d.id FROM devices d JOIN routers r ON r.id = d.router_id WHERE `+online+`
		AND (COALESCE(d.custom_name,'') = '' OR COALESCE(d.owner,'') = '') ORDER BY d.current_ip LIMIT 1`, net).Scan(&s.firstPending)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT p.port, COUNT(*) FROM port_states p JOIN devices d ON d.id = p.device_id
		JOIN routers r ON r.id = d.router_id WHERE `+online+` AND p.proto = 'tcp' AND p.state IN ('open','miss1')
		AND p.port IN (`+placeholders(len(sensitivePorts))+`) GROUP BY p.port`, //nolint:gosec // G202: só marcadores "?"
		append([]any{net}, intsAny(sensitivePorts)...)...)
	if err != nil {
		return s, err
	}
	count := map[int]int{}
	for rows.Next() {
		var port, n int
		if err := rows.Scan(&port, &n); err != nil {
			_ = rows.Close()
			return s, err
		}
		count[port] = n
	}
	if err := rows.Close(); err != nil {
		return s, err
	}
	var sens []string
	for _, p := range sensitivePorts {
		if n := count[p]; n > 0 {
			sens = append(sens, fmt.Sprintf("%d ×%d", p, n))
		}
	}
	s.sensitive = strings.Join(sens, ", ")
	if err := e.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key IN (`+placeholders(len(dangerousRules))+`) THEN 1 ELSE 0 END), 0)
		FROM findings WHERE network_id = ? AND status = 'open'`, //nolint:gosec // G202: só marcadores "?"
		append(append([]any{RuleInetPort}, anys(dangerousRules)...), net)...).Scan(&s.high, &s.medium, &s.inetPorts, &s.dangerous); err != nil {
		return s, err
	}
	return s, nil
}

func intsAny(v []int) []any {
	out := make([]any, len(v))
	for i, x := range v {
		out[i] = x
	}
	return out
}

// topFindings: até 3 achados altos/médios abertos, "regra (aparelho)", para a
// etapa 4. O título legível fica na interface; aqui vai o código da regra e o
// nome do aparelho.
func (e *Engine) topFindings(ctx context.Context, net string) ([]GuideLine, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT f.rule_key, f.target, f.severity,
		COALESCE(NULLIF(d.custom_name,''), NULLIF(d.detected_name,''), d.current_ip, '')
		FROM findings f LEFT JOIN devices d ON d.id = f.device_id
		WHERE f.network_id = ? AND f.status = 'open' AND f.severity IN ('high','medium')
		ORDER BY CASE f.severity WHEN 'high' THEN 0 ELSE 1 END, f.id LIMIT 3`, net)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []GuideLine
	for rows.Next() {
		var rule, target, severity, dev string
		if err := rows.Scan(&rule, &target, &severity, &dev); err != nil {
			return nil, err
		}
		t := findingTitle(rule)
		if rule == RuleNotApproved && severity == "high" {
			t = tx("Aparelho que ninguém reconhece na rede", "Device nobody recognizes on the network")
		}
		if target != "" && (rule == RuleInetPort || rule == RuleUPnPMap) {
			t = t.plus(tx(" "+target, " "+target))
		}
		if dev != "" {
			t = t.plus(tx(" ("+dev+")", " ("+dev+")"))
		}
		out = append(out, GuideLine{Color: LineGrey, Text: tx("· ", "· ").plus(t)})
	}
	return out, rows.Err()
}

// findingTitle: título curto do achado (os mesmos da tela Riscos da rede).
func findingTitle(rule string) Text {
	switch rule {
	case RuleTelnet:
		return tx("Telnet aberto", "Telnet open")
	case RuleFTP:
		return tx("FTP aberto", "FTP open")
	case RuleADB:
		return tx("ADB (depuração Android) aberto", "ADB (Android debugging) open")
	case RuleSMB1:
		return tx("SMBv1 ligado", "SMBv1 enabled")
	case RuleHTTPAdmin:
		return tx("Painel de administração sem HTTPS", "Admin panel without HTTPS")
	case RuleTLSOld:
		return tx("TLS antigo", "Old TLS")
	case RuleCertExpired:
		return tx("Certificado vencido", "Expired certificate")
	case RuleSNMPPublic:
		return tx(`SNMP com comunidade "public"`, `SNMP with "public" community`)
	case RuleUPnPIGD:
		return tx("UPnP ligado no roteador", "UPnP enabled on the router")
	case RuleUPnPMap:
		return tx("Porta aberta pelo UPnP", "Port opened by UPnP")
	case RuleDNSUnknown:
		return tx("DNS desconhecido", "Unknown DNS")
	case RuleRouterKEV:
		return tx("Firmware com falha usada por atacantes (KEV)", "Firmware with a flaw used by attackers (KEV)")
	case RuleRouterCVE:
		return tx("Firmware com falha conhecida", "Firmware with a known flaw")
	case RuleInetPort:
		return tx("Porta vista da internet", "Port seen from the internet")
	case RuleInetVulns:
		return tx("Falhas conhecidas vistas da internet", "Known flaws seen from the internet")
	case RuleInetTag:
		return tx("IP público marcado como suspeito", "Public IP flagged as suspicious")
	case RuleNotApproved:
		return tx("Aparelho fora da lista aprovada", "Device not on the approved list")
	case "router_remote":
		return tx("Gerência remota do roteador aberta", "Router remote management open")
	case RuleGuestLeak:
		return tx("Rede de visitantes não está isolada", "Guest network is not isolated")
	}
	return tx(rule, rule)
}

// Guide recalcula o Guia da rede (GuideState.Load).
func (e *Engine) Guide(ctx context.Context, net string) (*Guide, error) {
	g := &Guide{NetworkID: net, ComputedAt: e.nowStr(), ValidDays: GuideValidDays, Steps: []GuideStep{}, Criteria: []GuideCriterion{}}
	if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(name,'') FROM networks WHERE id = ?`, net).Scan(&g.NetworkName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s, err := e.guideStats(ctx, net)
	if err != nil {
		return nil, err
	}
	g.FirstPendingDeviceID = s.firstPending
	dhcp, err := e.LastDHCPCompare(ctx, net)
	if err != nil {
		return nil, err
	}
	dhcpOK := dhcp != nil && dhcp.OK
	var run RiskRun
	riskRan, err := e.getJSON(ctx, riskRunKey(net), &run)
	if err != nil {
		return nil, err
	}
	riskOK := riskRan && s.high == 0 && s.medium == 0
	consent, err := e.InternetConsent(ctx, net)
	if err != nil {
		return nil, err
	}
	var inet InternetState
	inetRan, err := e.getJSON(ctx, inetKey(net), &inet)
	if err != nil {
		return nil, err
	}
	skips := map[string]GuideSkip{}
	if _, err := e.getJSON(ctx, guideSkipKey(net), &skips); err != nil {
		return nil, err
	}
	var mark GuideMark
	if ok, err := e.getJSON(ctx, guideMarkKey(net), &mark); err != nil {
		return nil, err
	} else if ok {
		g.Mark = &mark
	}
	if _, err := e.getJSON(ctx, guideClientKey(net), &g.ClientHint); err != nil {
		return nil, err
	}

	// 1 Descobrir
	st1 := GuideStep{N: 1, Key: "discover", OK: s.scanAt != "" && s.portRuns > 0 && dhcpOK}
	if s.scanAt != "" {
		st1.Live = append(st1.Live, line(true, tx("Última varredura: ", "Last scan: ").plus(e.when(s.scanAt)).plus(tx(" · ", " · ")).
			plus(qty(s.online, "aparelho online", "aparelhos online", "device online", "devices online"))))
	} else {
		st1.Live = append(st1.Live, line(false, tx("Nenhuma varredura nesta rede ainda", "No scan on this network yet")))
	}
	if s.portRuns > 0 {
		st1.Live = append(st1.Live, line(true, tx("Portas sondadas: ", "Ports probed: ").plus(e.when(s.portRunAt))))
	} else {
		st1.Live = append(st1.Live, line(false, tx("Portas ainda não sondadas", "Ports not probed yet")))
	}
	st1.Live = append(st1.Live, line(dhcpOK, e.dhcpText(dhcp, true)),
		grey(tx("Etapa ok com varredura, sondagem e cobertura do DHCP de 95% ou mais.", "Step ok with scan, probing and DHCP coverage of 95% or more.")))

	// 2 Identificar
	st2 := GuideStep{N: 2, Key: "identify", OK: s.online > 0 && s.unnamed == 0 && s.noOwner == 0}
	st2.Live = append(st2.Live, line(s.online > 0, qty(s.online, "aparelho online", "aparelhos online", "device online", "devices online")))
	if s.unnamed == 0 {
		st2.Live = append(st2.Live, line(true, tx("Todos têm nome", "All have a name")))
	} else {
		st2.Live = append(st2.Live, line(false, qty(s.unnamed, "sem nome", "sem nome", "without a name", "without a name")))
	}
	if s.noOwner == 0 {
		st2.Live = append(st2.Live, line(true, tx("Todos têm responsável", "All have an owner")))
	} else {
		st2.Live = append(st2.Live, line(false, qty(s.noOwner, "sem responsável", "sem responsável", "without an owner", "without an owner")))
	}
	st2.Live = append(st2.Live, grey(tx("Etapa ok quando todo aparelho online tem nome e responsável.", "Step ok when every online device has a name and an owner.")))

	// 3 Portas
	probed := s.portRuns > 0 && s.unprobed == 0
	st3 := GuideStep{N: 3, Key: "ports", OK: s.online > 0 && probed}
	if probed {
		st3.Live = append(st3.Live, line(true, tx("Todos os aparelhos online foram sondados", "All online devices were probed")))
	} else {
		st3.Live = append(st3.Live, line(false, qty(s.unprobed, "aparelho sem sondagem", "aparelhos sem sondagem", "device not probed", "devices not probed").
			plus(tx(" desde a última mudança de IP", " since the last IP change"))))
	}
	if s.sensitive != "" {
		st3.Live = append(st3.Live, GuideLine{Color: LineOrange, Text: tx("Portas para revisar: "+s.sensitive, "Ports to review: "+s.sensitive)})
	} else {
		st3.Live = append(st3.Live, line(true, tx("Nenhuma porta de acesso remoto, compartilhamento ou banco de dados aberta",
			"No remote access, sharing or database port open")))
	}
	st3.Live = append(st3.Live, grey(tx("Etapa ok quando todos foram sondados. Revisar cada porta é com você.", "Step ok when all were probed. Reviewing each port is up to you.")))

	// 4 Riscos
	st4 := GuideStep{N: 4, Key: "risks", OK: riskOK}
	if !riskRan {
		st4.Live = append(st4.Live, GuideLine{Color: LineOrange, Text: tx("Central de riscos ainda não verificada", "Risk center not checked yet")})
	} else {
		if s.high > 0 {
			st4.Live = append(st4.Live, GuideLine{Color: LineRed, Text: qty(s.high, "alto aberto", "altos abertos", "high open", "high open")})
		}
		if s.medium > 0 {
			st4.Live = append(st4.Live, GuideLine{Color: LineOrange, Text: qty(s.medium, "médio aberto", "médios abertos", "medium open", "medium open")})
		}
		if s.high == 0 && s.medium == 0 {
			st4.Live = append(st4.Live, line(true, tx("Nenhum achado alto ou médio aberto", "No high or medium finding open")))
		}
		top, err := e.topFindings(ctx, net)
		if err != nil {
			return nil, err
		}
		st4.Live = append(st4.Live, top...)
	}
	st4.Live = append(st4.Live, grey(tx("Etapa ok quando não houver alto nem médio em aberto.", "Step ok when there is no high or medium open.")))

	// 5 Claude (opcional, sempre ok): liga/desliga e análises dos últimos 30 dias
	// (GuideState etapa 5 e Inventory.GuideStats "analyses30" da v0.8.5).
	aiOn, analyses, err := e.guideClaude(ctx, net)
	if err != nil {
		return nil, err
	}
	onLine := grey(tx("Análise com Claude desligada (opcional)", "Analysis with Claude off (optional)"))
	if aiOn {
		onLine = line(true, tx("Análise com Claude ligada", "Analysis with Claude on"))
	}
	st5 := GuideStep{N: 5, Key: "claude", OK: true, Optional: true, Live: []GuideLine{
		onLine,
		grey(tx(fmt.Sprintf("%d %s nos últimos 30 dias", analyses, plural(analyses, "análise", "análises")),
			fmt.Sprintf("%d %s in the last 30 days", analyses, plural(analyses, "analysis", "analyses")))),
		grey(tx("Etapa opcional: não impede a conclusão.", "Optional step: does not block completion.")),
	}}

	// 6 Rede OK: os critérios
	add := func(key, state string, title, detail Text, action string) {
		g.Criteria = append(g.Criteria, GuideCriterion{Key: key, State: state, Title: title, Detail: detail, Action: action})
	}
	add("dhcp", okOr(dhcpOK, CritPending), tx("Comparar com DHCP: 95% ou mais", "Compare with DHCP: 95% or more"), e.dhcpText(dhcp, false), "comparar")
	var names Text
	if s.unnamed == 0 && s.noOwner == 0 {
		names = qty(s.online, "aparelho online identificado", "aparelhos online identificados", "online device identified", "online devices identified")
	} else {
		names = tx(strconv.Itoa(s.unnamed)+" sem nome · ", strconv.Itoa(s.unnamed)+" without a name · ").
			plus(qty(s.noOwner, "sem responsável", "sem responsável", "without an owner", "without an owner"))
	}
	add("names", okOr(s.online > 0 && s.unnamed == 0 && s.noOwner == 0, CritPending), tx("Todo aparelho tem nome e responsável", "Every device has a name and an owner"), names, "mostrar")
	notChecked := tx("Central de riscos ainda não verificada", "Risk center not checked yet")
	var risk Text
	switch {
	case !riskRan:
		risk = notChecked
	case riskOK:
		risk = tx("Verificado em ", "Checked on ").plus(e.when(run.At))
	default:
		risk = join(" · ", qty(s.high, "alto", "altos", "high", "high"), qty(s.medium, "médio", "médios", "medium", "medium"))
	}
	add("risks", okOr(riskOK, CritPending), tx("Nenhum achado alto ou médio aberto", "No high or medium finding open"), risk, "riscos")
	inetTitle := tx("Nenhuma porta vista da internet", "No port seen from the internet")
	switch {
	case consent != "1":
		add("internet", CritConfirm, inetTitle, tx("Consulta à internet desligada · ligue na Central de riscos", "Internet lookup off · turn it on in the Risk center"), "riscos")
	case !inetRan || (inet.Status != "ok" && inet.Status != "clean"):
		add("internet", CritConfirm, inetTitle, tx("Sem resposta do Shodan · verifique de novo", "No answer from Shodan · check again"), "riscos")
	case s.inetPorts == 0:
		add("internet", CritOK, inetTitle, tx("Shodan InternetDB · ", "Shodan InternetDB · ").plus(e.when(inet.At)), "riscos")
	default:
		add("internet", CritPending, inetTitle, qty(s.inetPorts, "porta vista", "portas vistas", "port seen", "ports seen").
			plus(tx(" da internet", " from the internet")), "riscos")
	}
	var danger Text
	switch {
	case !riskRan:
		danger = notChecked
	case s.dangerous == 0:
		danger = tx("Nenhum encontrado", "None found")
	default:
		danger = qty(s.dangerous, "serviço perigoso aberto", "serviços perigosos abertos", "dangerous service open", "dangerous services open")
	}
	add("dangerous", okOr(riskRan && s.dangerous == 0, CritPending), tx(`Sem Telnet, FTP, ADB, SMBv1, SNMP "public"`, `No Telnet, FTP, ADB, SMBv1, SNMP "public"`), danger, "riscos")
	var probe Text
	switch {
	case s.portRuns == 0:
		probe = tx("Portas ainda não sondadas", "Ports not probed yet")
	case s.unprobed == 0:
		probe = tx("Sondagem completa ", "Probing complete ").plus(e.when(s.portRunAt))
	default:
		probe = qty(s.unprobed, "aparelho sem sondagem", "aparelhos sem sondagem", "device not probed", "devices not probed")
	}
	add("probed", okOr(probed, CritPending), tx("Portas sondadas depois da última mudança", "Ports probed after the last change"), probe, "varrer")
	pwTitle := tx("Senhas de fábrica trocadas", "Default passwords changed")
	if g.Mark != nil && e.recent(g.Mark.At) {
		add("passwords", CritOK, pwTitle, tx("Confirmado à mão em ", "Confirmed by hand on ").plus(e.when(g.Mark.At)).plus(tx(": "+g.Mark.Text, ": "+g.Mark.Text)), "marcar")
	} else {
		add("passwords", CritConfirm, pwTitle, tx("O app não testa senhas · confirme à mão", "The app does not test passwords · confirm by hand"), "marcar")
	}
	if err := e.guideApproval(ctx, g, net); err != nil {
		return nil, err
	}
	if err := e.guideRouter(ctx, g, net); err != nil {
		return nil, err
	}
	if err := e.guideGuest(ctx, g, net); err != nil {
		return nil, err
	}
	for _, c := range g.Criteria {
		if c.State == CritOK {
			g.OKCount++
		}
	}
	st6 := GuideStep{N: 6, Key: "network_ok", OK: g.OKCount == len(g.Criteria), Live: []GuideLine{}}
	g.Steps = []GuideStep{st1, st2, st3, st4, st5, st6}
	for i := range g.Steps {
		st := &g.Steps[i]
		if sk, ok := skips[strconv.Itoa(st.N)]; ok && !st.OK && st.N < GuideSteps {
			st.Skip = &sk
		}
		if st.OK || st.Skip != nil {
			g.DoneSteps++
		}
	}
	if g.Last, err = e.lastGuideRun(ctx, net); err != nil {
		return nil, err
	}
	if g.Last != nil {
		g.Badge = "ok"
		if g.Last.Expired {
			g.Badge = "expired"
		}
	}
	return g, nil
}

func line(ok bool, t Text) GuideLine {
	if ok {
		return GuideLine{Color: LineGreen, Text: t}
	}
	return GuideLine{Color: LineOrange, Text: t}
}

// guideClaude lê se a análise com Claude está ligada (ai.enabled) e quantas
// análises e scans ativos deram certo nesta rede nos últimos 30 dias.
func (e *Engine) guideClaude(ctx context.Context, net string) (bool, int, error) {
	var on string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'ai.enabled'`).Scan(&on)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, 0, err
	}
	since := store.FormatTime(e.now().Add(-30 * 24 * time.Hour))
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vuln_analyses
		WHERE network_id = ? AND status = 'ok' AND analyzed_at >= ?`, net, since).Scan(&n); err != nil {
		return false, 0, err
	}
	return on == "1", n, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func grey(t Text) GuideLine { return GuideLine{Color: LineGrey, Text: t} }

func okOr(ok bool, otherwise string) string {
	if ok {
		return CritOK
	}
	return otherwise
}

// dhcpText: linha da etapa 1 (live) ou detalhe do critério 1.
func (e *Engine) dhcpText(c *DHCPCompare, live bool) Text {
	if c == nil || c.Total == 0 {
		if live {
			return tx("Comparar com DHCP: ainda não feito nesta rede", "Compare with DHCP: not done on this network yet")
		}
		return tx("Ainda não comparado nesta rede", "Not compared on this network yet")
	}
	n := fmt.Sprintf("%d", c.Matched)
	tail := tx(fmt.Sprintf(" (%d%%) · ", c.Percent), fmt.Sprintf(" (%d%%) · ", c.Percent)).plus(e.when(c.At))
	if live {
		return tx("Comparar com DHCP: "+n+" de "+strconv.Itoa(c.Total), "Compare with DHCP: "+n+" of "+strconv.Itoa(c.Total)).plus(tail)
	}
	return tx(n+" de ", n+" of ").plus(qty(c.Total, "aparelho", "aparelhos", "device", "devices")).plus(tail)
}

// guideApproval: critério "Aparelhos aprovados com o cliente" e o resumo da
// lista para o relatório.
func (e *Engine) guideApproval(ctx context.Context, g *Guide, net string) error {
	title := tx("Aparelhos aprovados com o cliente", "Devices approved with the customer")
	b, err := e.baseline(ctx, e.db, net)
	if err != nil {
		return err
	}
	if b == nil {
		g.Criteria = append(g.Criteria, GuideCriterion{Key: "approved", State: CritPending, Title: title,
			Detail: tx("Lista ainda não aprovada nesta rede", "List not approved on this network yet"), Action: "autorizados"})
		return nil
	}
	c, err := e.ApprovalCounts(ctx, net)
	if err != nil {
		return err
	}
	ea := &GuideEdgeApproval{At: b.ApprovedAt, By: b.ApprovedBy}
	rows, err := e.db.QueryContext(ctx, `SELECT p.status, COALESCE(NULLIF(d.custom_name,''), NULLIF(d.detected_name,''), d.current_ip, d.id)
		FROM device_approvals p JOIN devices d ON d.id = p.device_id
		WHERE p.network_id = ? AND d.merged_into IS NULL
		  AND (p.status = 'unrecognized' OR (p.status = 'pending' AND d.presence_state <> 'absent'))
		ORDER BY p.flagged_at, p.device_id`, net)
	if err != nil {
		return err
	}
	for rows.Next() {
		var status, name string
		if err := rows.Scan(&status, &name); err != nil {
			_ = rows.Close()
			return err
		}
		ea.OutCount++
		if len(ea.OutNames) < 6 {
			ea.OutNames = append(ea.OutNames, name)
			ea.OutUnrec = append(ea.OutUnrec, status == ApprovalUnrecognized)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	g.Edge.Approval = ea
	if c.Pending > 0 || c.Unrecognized > 0 {
		var parts []Text
		if c.Pending > 0 {
			parts = append(parts, qty(c.Pending, "fora da lista", "fora da lista", "not on the list", "not on the list"))
		}
		if c.Unrecognized > 0 {
			parts = append(parts, qty(c.Unrecognized, "não reconhecido", "não reconhecidos", "unrecognized", "unrecognized"))
		}
		g.Criteria = append(g.Criteria, GuideCriterion{Key: "approved", State: CritPending, Title: title, Detail: join(" · ", parts...), Action: "autorizados"})
		return nil
	}
	g.Criteria = append(g.Criteria, GuideCriterion{Key: "approved", State: CritOK, Title: title,
		Detail: qty(c.Authorized, "autorizado", "autorizados", "authorized", "authorized").plus(tx(" · aprovado em ", " · approved on ")).plus(e.when(b.ApprovedAt)),
		Action: "autorizados"})
	return nil
}

// guideRouter: critério "Roteador conferido" e o mapa da borda. Com mais de
// um roteador na rede vale o verificado mais recentemente.
func (e *Engine) guideRouter(ctx context.Context, g *Guide, net string) error {
	title := tx("Roteador conferido", "Router checked")
	crit := func(state string, detail Text) {
		g.Criteria = append(g.Criteria, GuideCriterion{Key: "router", State: state, Title: title, Detail: detail, Action: "roteador"})
	}
	infos, err := e.RouterInfos(ctx, net)
	if err != nil {
		return err
	}
	var ri *RouterInfo
	for i := range infos {
		if ri == nil || infos[i].CheckedAt > ri.CheckedAt {
			ri = &infos[i]
		}
	}
	if ri == nil || ri.CheckedAt == "" || ri.Result == nil {
		crit(CritPending, tx("Roteador ainda não verificado", "Router not checked yet"))
		return nil
	}
	rr := ri.Result
	er := &GuideEdgeRouter{CheckedAt: ri.CheckedAt, WPSAt: ri.Manual[RouterManualWPS], WPAAt: ri.Manual[RouterManualWPA], DNSState: "none"}
	er.Model = strings.TrimSpace(strings.Join([]string{rr.Manufacturer, rr.ModelName, rr.ModelNumber}, " "))
	er.UPnP = "off"
	if rr.UPnP == proto.UPnPYes {
		er.UPnP = "on"
	}
	for _, m := range rr.Maps {
		er.MapsCount++
		if len(er.Maps) < 4 {
			who := m.InternalClient
			if n := ri.ClientNames[m.InternalClient]; n != "" {
				who = n
			}
			er.Maps = append(er.Maps, fmt.Sprintf("%s %d → %s", m.Protocol, m.ExternalPort, who))
		}
	}
	if er.MapsCount > 0 {
		er.UPnP = "maps"
	}
	for _, d := range ri.DNS {
		er.DNS = append(er.DNS, d.IP)
		if er.DNSState != "unknown" {
			er.DNSState = "ok"
		}
		if d.Status == DNSUnknown {
			er.DNSState = "unknown"
		}
	}
	g.Edge.Router = er

	// Problemas = achados abertos no gateway (portas abertas pelo UPnP, DNS desconhecido).
	var nMaps, nDNS, nKEV, nCVE int
	if err := e.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN rule_key = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN rule_key = ? THEN 1 ELSE 0 END), 0)
		FROM findings WHERE network_id = ? AND status = 'open' AND COALESCE(device_id,'') = ?`,
		RuleUPnPMap, RuleDNSUnknown, RuleRouterKEV, RuleRouterCVE, net, ri.GatewayDeviceID).Scan(&nMaps, &nDNS, &nKEV, &nCVE); err != nil {
		return err
	}
	var problems []Text
	if nMaps > 0 {
		problems = append(problems, qty(nMaps, "porta aberta pelo UPnP", "portas abertas pelo UPnP", "port opened by UPnP", "ports opened by UPnP"))
	}
	if nDNS > 0 {
		problems = append(problems, tx("DNS desconhecido", "Unknown DNS"))
	}
	if nKEV > 0 {
		problems = append(problems, tx("firmware com falha do KEV", "firmware with a KEV flaw"))
	} else if nCVE > 0 {
		problems = append(problems, tx("firmware com falha conhecida", "firmware with a known flaw"))
	}
	wpsOK, wpaOK := e.recent(er.WPSAt), e.recent(er.WPAAt)
	switch {
	case !e.recent(ri.CheckedAt):
		crit(CritPending, tx("Última verificação em ", "Last check on ").plus(e.when(ri.CheckedAt)).plus(tx(" · verifique de novo", " · check again")))
	case len(problems) > 0:
		crit(CritPending, join(" · ", problems...))
	case !wpsOK || !wpaOK:
		var miss []Text
		if !wpsOK {
			miss = append(miss, tx("WPS desligado", "WPS off"))
		}
		if !wpaOK {
			miss = append(miss, tx("WPA2/WPA3", "WPA2/WPA3"))
		}
		crit(CritConfirm, tx("Falta confirmar à mão: ", "Still to confirm by hand: ").plus(join(" e ", miss...)))
	default:
		up := tx("UPnP desligado", "UPnP off")
		if er.UPnP != "off" {
			up = tx("UPnP sem portas abertas", "UPnP with no open ports")
		}
		crit(CritOK, up.plus(tx(" · DNS conhecido · WPS e WPA confirmados · ", " · known DNS · WPS and WPA confirmed · ")).plus(e.when(ri.CheckedAt)))
	}
	return nil
}

// guideGuest: critério "Rede de visitantes isolada" e o resumo do teste.
func (e *Engine) guideGuest(ctx context.Context, g *Guide, net string) error {
	title := tx("Rede de visitantes isolada", "Guest network isolated")
	crit := func(state string, detail Text) {
		g.Criteria = append(g.Criteria, GuideCriterion{Key: "guest", State: state, Title: title, Detail: detail, Action: "isolamento"})
	}
	v, err := e.Isolation(ctx, net)
	if err != nil {
		return err
	}
	g.Edge.Guest.State = "none"
	if v.NA != nil {
		g.Edge.Guest = GuideEdgeGuest{State: "na", At: v.NA.At, NAReason: v.NA.Reason}
	}
	last := v.Last
	if last != nil {
		g.Edge.Guest = GuideEdgeGuest{State: last.Result, At: last.FinishedAt, From: last.GuestName, Subnet: last.GuestSubnet,
			Tested: last.Tested, Reachable: last.Reachable}
	}
	switch {
	case last != nil && last.Result == IsolationLeaks:
		crit(CritPending, tx("Vaza: ", "Leaks: ").plus(qty(last.Reachable, "aparelho alcançável", "aparelhos alcançáveis", "device reachable", "devices reachable")).
			plus(tx(" · ", " · ")).plus(e.when(last.FinishedAt)))
	case last != nil && last.Result == IsolationIsolated && e.recent(last.FinishedAt):
		d := tx("Isolada · testada em ", "Isolated · tested on ").plus(e.when(last.FinishedAt))
		if last.GuestName != "" {
			d = d.plus(tx(" a partir de "+last.GuestName, " from "+last.GuestName))
		}
		crit(CritOK, d)
	case v.NA != nil:
		crit(CritOK, tx("Não se aplica: "+v.NA.Reason, "Not applicable: "+v.NA.Reason))
	case last != nil && last.Result == IsolationIsolated:
		crit(CritPending, tx("Testada em ", "Tested on ").plus(e.when(last.FinishedAt)).plus(tx(" · teste de novo", " · test again")))
	default:
		crit(CritPending, tx("Ainda não testada", "Not tested yet"))
	}
	return nil
}

func (e *Engine) lastGuideRun(ctx context.Context, net string) (*GuideRun, error) {
	var r GuideRun
	err := e.db.QueryRowContext(ctx, `SELECT id, done_at, username, technician, client, ok_count, total, exceptions, reason
		FROM guide_runs WHERE network_id = ? ORDER BY id DESC LIMIT 1`, net).
		Scan(&r.ID, &r.DoneAt, &r.Username, &r.Technician, &r.Client, &r.OKCount, &r.Total, &r.Exceptions, &r.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.fillValidity(&r)
	return &r, nil
}

func (e *Engine) fillValidity(r *GuideRun) {
	r.DaysSince = e.daysSince(r.DoneAt)
	if t, err := store.ParseTime(r.DoneAt); err == nil {
		r.ValidUntil = store.FormatTime(t.Add(GuideValidDays * 24 * time.Hour))
	}
	r.Expired = r.DaysSince < 0 || r.DaysSince >= GuideValidDays
}

// SetGuideSkip pula (reason ≠ "") ou retoma (reason = "") uma etapa de 1 a 5.
// Etapa já ok não se pula (no original o botão fica desabilitado).
func (e *Engine) SetGuideSkip(ctx context.Context, net string, step int, reason, by string) error {
	if step < 1 || step >= GuideSteps {
		return ErrGuideStep
	}
	if reason != "" {
		g, err := e.Guide(ctx, net)
		if err != nil {
			return err
		}
		if g.Steps[step-1].OK {
			return ErrGuideStep
		}
	}
	return e.db.Tx(ctx, func(t *sql.Tx) error {
		skips := map[string]GuideSkip{}
		var raw string
		err := t.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, guideSkipKey(net)).Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &skips)
		}
		k := strconv.Itoa(step)
		if reason == "" {
			delete(skips, k)
		} else {
			skips[k] = GuideSkip{Reason: reason, By: by, At: e.nowStr()}
		}
		return setJSON(ctx, t, guideSkipKey(net), skips)
	})
}

// SetGuideMark grava (text ≠ "") ou apaga a confirmação "senhas de fábrica
// trocadas". Vale 30 dias.
func (e *Engine) SetGuideMark(ctx context.Context, net, text, by string) error {
	return e.db.Tx(ctx, func(t *sql.Tx) error {
		if text == "" {
			_, err := t.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, guideMarkKey(net))
			return err
		}
		return setJSON(ctx, t, guideMarkKey(net), GuideMark{At: e.nowStr(), Text: text, By: by})
	})
}

// ConcludeInput são os campos de "Concluir verificação".
type ConcludeInput struct {
	UserID     string
	Username   string
	Technician string // nome no relatório; vazio = o usuário
	Client     string // "Cliente / local" do relatório
	Reason     string // obrigatório com pendência
}

// ConcludeGuide fecha a verificação (GuideWindow.Conclude): recalcula, exige
// motivo se houver critério não ok, grava a foto (as etapas com os pulos, os
// critérios e a borda) e apaga os pulos. Devolve a verificação gravada e a
// foto.
func (e *Engine) ConcludeGuide(ctx context.Context, net string, in ConcludeInput) (*GuideRun, *Guide, error) {
	g, err := e.Guide(ctx, net)
	if err != nil {
		return nil, nil, err
	}
	var pend []string
	for _, c := range g.Criteria {
		if c.State != CritOK {
			pend = append(pend, c.Title.PT)
		}
	}
	if len(pend) > 0 && in.Reason == "" {
		return nil, nil, ErrGuideReason
	}
	if len(pend) == 0 {
		in.Reason = ""
	}
	if in.Technician == "" {
		in.Technician = in.Username
	}
	g.Last, g.Badge = nil, ""
	snap, err := json.Marshal(g)
	if err != nil {
		return nil, nil, err
	}
	r := &GuideRun{DoneAt: e.nowStr(), Username: in.Username, Technician: in.Technician, Client: in.Client, OKCount: g.OKCount,
		Total: len(g.Criteria), Exceptions: strings.Join(pend, "; "), Reason: in.Reason}
	err = e.db.Tx(ctx, func(t *sql.Tx) error {
		res, err := t.ExecContext(ctx, `INSERT INTO guide_runs (network_id, done_at, user_id, username, technician, client, ok_count, total,
			exceptions, reason, snapshot_json) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?)`,
			net, r.DoneAt, in.UserID, r.Username, r.Technician, r.Client, r.OKCount, r.Total, r.Exceptions, r.Reason, string(snap))
		if err != nil {
			return err
		}
		if r.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		if _, err := t.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, guideSkipKey(net)); err != nil {
			return err
		}
		if in.Client != "" {
			return setJSON(ctx, t, guideClientKey(net), in.Client)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	e.fillValidity(r)
	return r, g, nil
}

// GuideSnapshot devolve uma verificação concluída e a foto dela (o que o
// relatório imprime). id 0 = a mais recente.
func (e *Engine) GuideSnapshot(ctx context.Context, net string, id int64) (*GuideRun, *Guide, error) {
	var r GuideRun
	var raw string
	q := `SELECT id, done_at, username, technician, client, ok_count, total, exceptions, reason, snapshot_json
		FROM guide_runs WHERE network_id = ?`
	args := []any{net}
	if id > 0 {
		q += ` AND id = ?`
		args = append(args, id)
	}
	err := e.db.QueryRowContext(ctx, q+` ORDER BY id DESC LIMIT 1`, args...).
		Scan(&r.ID, &r.DoneAt, &r.Username, &r.Technician, &r.Client, &r.OKCount, &r.Total, &r.Exceptions, &r.Reason, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	var g Guide
	if err := json.Unmarshal([]byte(raw), &g); err != nil {
		return nil, nil, err
	}
	e.fillValidity(&r)
	return &r, &g, nil
}

// GuideRuns lista as verificações concluídas da rede, da mais recente.
func (e *Engine) GuideRuns(ctx context.Context, net string, limit int) ([]GuideRun, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, done_at, username, technician, client, ok_count, total, exceptions, reason
		FROM guide_runs WHERE network_id = ? ORDER BY id DESC LIMIT ?`, net, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []GuideRun{}
	for rows.Next() {
		var r GuideRun
		if err := rows.Scan(&r.ID, &r.DoneAt, &r.Username, &r.Technician, &r.Client, &r.OKCount, &r.Total, &r.Exceptions, &r.Reason); err != nil {
			return nil, err
		}
		e.fillValidity(&r)
		out = append(out, r)
	}
	return out, rows.Err()
}
