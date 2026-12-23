package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Rede de visitantes, modo "2ª interface" (IsolationWindow/IsolationTester e
// Inventory.SaveIsolationTest da v0.8.5; /mnt/project-files/xojo-v085/
// visitantes.md). O agente tem uma interface na rede de visitantes e relata
// o que respondeu; aqui ficam o estado da interface (principal, mesma faixa,
// outra rede), o veredito por alvo, o resultado e o achado guest_leak.

// RuleGuestLeak é o achado de rede de visitantes que enxerga a principal.
const RuleGuestLeak = "guest_leak"

// Resultados do teste.
const (
	IsolationIsolated     = "isolated"
	IsolationLeaks        = "leaks"
	IsolationInconclusive = "inconclusive"
)

// Estado da interface de visitantes em relação à rede principal (LiveState).
const (
	GuestStateNone  = "none"  // sem interface, sem IP ou sem gateway
	GuestStateMain  = "main"  // mesma faixa e mesmo roteador: visitantes na mesma faixa, ou conectada na principal por engano
	GuestStateSame  = "same"  // outra rede, mas com a mesma faixa de IP da principal
	GuestStateOther = "other" // outra rede: pronto para testar
)

// Veredito por alvo (linha da matriz do original).
const (
	VerdictReached = "yes"     // respondeu: vaza
	VerdictBlocked = "no"      // não respondeu
	VerdictOther   = "other"   // respondeu, mas outro aparelho (MAC diferente) na mesma faixa
	VerdictOffline = "offline" // fora do ar no último scan e sem resposta: não conta
)

// ErrNoIsolationTargets: nenhum aparelho da rede principal com IP conhecido.
var ErrNoIsolationTargets = errors.New("nenhum aparelho da rede principal com IP conhecido: varra a rede principal antes")

// Com a mesma faixa e o mesmo roteador, só o nome do Wi-Fi diz se a interface
// está mesmo na rede de visitantes.
var (
	ErrGuestNameNeeded = errors.New("mesma faixa e mesmo roteador da rede principal: falta o nome da rede de visitantes")
	ErrWrongWiFi       = errors.New("a interface está em outro Wi-Fi, não no de visitantes")
)

// MaxIsolationDevices: aparelhos por teste (o roteador principal vem a mais).
const MaxIsolationDevices = 60

// GuestDetect é o que o agente viu da interface de visitantes.
type GuestDetect struct {
	At              string `json:"at"`
	AgentID         string `json:"agent_id"`
	Error           string `json:"error,omitempty"`
	Detail          string `json:"detail,omitempty"`
	Interface       string `json:"interface,omitempty"`
	GuestIP         string `json:"guest_ip,omitempty"`
	GuestSubnet     string `json:"guest_subnet,omitempty"`
	GuestGatewayIP  string `json:"guest_gateway_ip,omitempty"`
	GuestGatewayMAC string `json:"guest_gateway_mac,omitempty"`
	SSID            string `json:"ssid,omitempty"` // Wi-Fi em que a interface está
	// State é calculado na leitura (a rede principal pode mudar).
	State string `json:"state"`
}

// IsolationRow é a linha de um alvo no resultado.
type IsolationRow struct {
	IP       string `json:"ip"`
	DeviceID string `json:"device_id,omitempty"`
	Router   bool   `json:"router,omitempty"`
	Ping     bool   `json:"ping"`
	ARP      bool   `json:"arp,omitempty"` // respondeu ao ARP com um MAC dele
	Open     []int  `json:"open,omitempty"`
	Tested   []int  `json:"tested,omitempty"`
	Verdict  string `json:"verdict"`
}

// IsolationTestView é um teste gravado.
type IsolationTestView struct {
	ID              int64          `json:"id"`
	TestID          string         `json:"test_id"`
	GuestName       string         `json:"guest_name"`
	Interface       string         `json:"interface"`
	GuestSubnet     string         `json:"guest_subnet"`
	GuestGatewayMAC string         `json:"guest_gateway_mac,omitempty"`
	StartedAt       string         `json:"started_at"`
	FinishedAt      string         `json:"finished_at"`
	Result          string         `json:"result"`
	Tested          int            `json:"tested"`
	Reachable       int            `json:"reachable"`
	SameSubnet      bool           `json:"same_subnet"`
	Rows            []IsolationRow `json:"rows"`
}

// GuestNA é o "Não tem rede de visitantes?" (guide_visit_na do original).
type GuestNA struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
	By     string `json:"by,omitempty"`
}

// IsolationView é a resposta da tela.
type IsolationView struct {
	MainSubnet string             `json:"main_subnet,omitempty"`
	Targets    int                `json:"targets"` // aparelhos com IP conhecido
	Detect     *GuestDetect       `json:"detect,omitempty"`
	Last       *IsolationTestView `json:"last,omitempty"`
	// Running: teste enviado e ainda sem resultado.
	Running   bool     `json:"running"`
	GuestName string   `json:"guest_name,omitempty"` // do último pedido
	NA        *GuestNA `json:"na,omitempty"`
}

type isoTarget struct {
	IP       string `json:"ip"`
	DeviceID string `json:"device_id,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Router   bool   `json:"router,omitempty"`
	Online   bool   `json:"online"`
	Ports    []int  `json:"ports,omitempty"`
}

type isoPending struct {
	TestID    string      `json:"test_id"`
	AgentID   string      `json:"agent_id"`
	GuestName string      `json:"guest_name"`
	At        string      `json:"at"`
	Targets   []isoTarget `json:"targets"`
	Done      bool        `json:"done"`
}

func isoDetectKey(net string) string  { return "iso_detect." + net }
func isoPendingKey(net string) string { return "iso_pending." + net }
func guestNAKey(net string) string    { return "guide_visit_na." + net }

// isoPendingTTL: teste sem resultado depois disso deixa de contar como "rodando".
const isoPendingTTL = 3 * time.Minute

// mainRouter devolve a sub-rede e o gateway (IP e MAC) da rede principal
// coberta pelo agente (o 1º roteador do escopo dele).
func (e *Engine) mainRouter(ctx context.Context, q kpiDB, networkID string) (subnet, gwIP, gwMAC string, err error) {
	err = q.QueryRowContext(ctx, `SELECT COALESCE(subnet_cidr,''), COALESCE(gateway_ip,''), COALESCE(gateway_mac,'') FROM routers
		WHERE network_id = ? ORDER BY (SELECT COUNT(*) FROM devices d WHERE d.router_id = routers.id) DESC, created_at LIMIT 1`, networkID).
		Scan(&subnet, &gwIP, &gwMAC)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

func guestState(d *GuestDetect, mainSubnet, mainGwMAC string) string {
	if d == nil || d.Error != "" || d.GuestSubnet == "" {
		return GuestStateNone
	}
	if mainSubnet == "" || d.GuestSubnet != mainSubnet {
		return GuestStateOther
	}
	gm := strings.ToLower(d.GuestGatewayMAC)
	if gm == "" || mainGwMAC == "" || gm == strings.ToLower(mainGwMAC) {
		return GuestStateMain
	}
	return GuestStateSame
}

// checkGuestWiFi confere o Wi-Fi da interface quando a faixa e o roteador são os
// da rede principal. Sem o nome do Wi-Fi (cabo, VLAN, agente antigo) vale a
// palavra do técnico.
func checkGuestWiFi(d *GuestDetect, state, guestName string) error {
	switch {
	case state != GuestStateMain:
		return nil
	case strings.TrimSpace(guestName) == "":
		return ErrGuestNameNeeded
	case d.SSID != "" && !strings.EqualFold(strings.TrimSpace(d.SSID), strings.TrimSpace(guestName)):
		return ErrWrongWiFi
	}
	return nil
}

// isoVerdict decide a linha de um alvo a partir do que respondeu. macs são os
// MACs conhecidos do aparelho; state é o da interface de visitantes.
func isoVerdict(r proto.IsolationTargetResult, macs []string, state string) (verdict string, arp bool) {
	seen := r.SeenMACs
	if len(seen) == 0 && r.SeenMAC != "" {
		seen = []string{r.SeenMAC}
	}
	sameRange := state == GuestStateMain || state == GuestStateSame
	arp = sameRange && slices.ContainsFunc(seen, func(m string) bool {
		return slices.ContainsFunc(macs, func(k string) bool { return strings.EqualFold(k, m) })
	})
	answered := r.Ping || len(r.Open) > 0
	// Um roteador só atende as duas redes: ali o IP é único, e quem responde é
	// o aparelho da casa, qualquer que seja o caminho.
	oneRouter := state == GuestStateMain
	switch {
	case arp:
		return VerdictReached, true
	case !answered:
		return VerdictBlocked, false
	case !sameRange || oneRouter:
		return VerdictReached, false
	case r.ViaGateway, len(macs) > 0 && len(seen) > 0:
		// Outro roteador com a mesma faixa: alguém da rede de visitantes tem o mesmo IP.
		return VerdictOther, false
	}
	return VerdictReached, false
}

// PrepareIsolation monta os alvos do teste (roteador principal nas portas 80
// e 443, se a rede de visitantes tem outra faixa, e até 60 aparelhos com o
// último IP e até 3 portas TCP já vistas abertas) e guarda o pedido para
// avaliar a resposta.
func (e *Engine) PrepareIsolation(ctx context.Context, networkID, agentID, testID, guestName string) ([]proto.IsolationTarget, error) {
	var detect GuestDetect
	hasDetect, err := e.getJSON(ctx, isoDetectKey(networkID), &detect)
	if err != nil {
		return nil, err
	}
	subnet, gwIP, gwMAC, err := e.mainRouter(ctx, e.db, networkID)
	if err != nil {
		return nil, err
	}
	state := GuestStateNone
	if hasDetect {
		state = guestState(&detect, subnet, gwMAC)
	}
	if err := checkGuestWiFi(&detect, state, guestName); err != nil {
		return nil, err
	}
	sameSubnet := state == GuestStateSame
	var targets []isoTarget
	seen := map[string]bool{}
	if a, err := netip.ParseAddr(gwIP); err == nil && a.Is4() && !sameSubnet && gwIP != detect.GuestGatewayIP {
		targets = append(targets, isoTarget{IP: gwIP, Router: true, Online: true, Ports: []int{80, 443}})
		seen[gwIP] = true
	}
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, a.ip, COALESCE(d.current_mac,''), d.presence_state FROM devices d
		JOIN `+deviceAddrs+` a ON a.device_id = d.id WHERE d.merged_into IS NULL
		AND d.router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?) AND `+notAgent+` ORDER BY a.ip`, agentID)
	if err != nil {
		return nil, err
	}
	var devs []isoTarget
	for rows.Next() {
		var t isoTarget
		var state string
		if err := rows.Scan(&t.DeviceID, &t.IP, &t.MAC, &state); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if a, err := netip.ParseAddr(t.IP); err != nil || !a.Is4() || seen[t.IP] {
			continue
		}
		seen[t.IP] = true
		t.Online = state == StateOnline || state == StateNew
		devs = append(devs, t)
		if len(devs) >= MaxIsolationDevices {
			break
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNoIsolationTargets
	}
	for i := range devs {
		prow, err := e.db.QueryContext(ctx, `SELECT port FROM port_states WHERE device_id = ? AND proto = 'tcp' AND state = 'open'
			ORDER BY port LIMIT ?`, devs[i].DeviceID, proto.MaxIsolationPorts)
		if err != nil {
			return nil, err
		}
		for prow.Next() {
			var p int
			if err := prow.Scan(&p); err != nil {
				_ = prow.Close()
				return nil, err
			}
			devs[i].Ports = append(devs[i].Ports, p)
		}
		if err := prow.Close(); err != nil {
			return nil, err
		}
	}
	targets = append(targets, devs...)
	pend := isoPending{TestID: testID, AgentID: agentID, GuestName: guestName, At: e.nowStr(), Targets: targets}
	if err := e.db.Tx(ctx, func(tx *sql.Tx) error { return setJSON(ctx, tx, isoPendingKey(networkID), pend) }); err != nil {
		return nil, err
	}
	out := make([]proto.IsolationTarget, len(targets))
	for i, t := range targets {
		out[i] = proto.IsolationTarget{IP: t.IP, Ports: t.Ports}
	}
	return out, nil
}

func (e *Engine) applyIsolation(ctx context.Context, tx *sql.Tx, agentID string, observedAt time.Time, ir *proto.IsolationResult) error {
	var netID string
	if err := tx.QueryRowContext(ctx, `SELECT network_id FROM agents WHERE id = ?`, agentID).Scan(&netID); err != nil {
		return err
	}
	det := GuestDetect{At: store.FormatTime(observedAt), AgentID: agentID, Error: ir.Error, Detail: ir.Detail, Interface: ir.Interface,
		GuestIP: ir.GuestIP, GuestSubnet: ir.GuestSubnet, GuestGatewayIP: ir.GuestGatewayIP, GuestGatewayMAC: ir.GuestGatewayMAC,
		SSID: strings.TrimSpace(strings.ReplaceAll(ir.SSID, "|", "/"))}
	if err := setJSON(ctx, tx, isoDetectKey(netID), det); err != nil {
		return err
	}
	if ir.DetectOnly {
		return nil
	}
	var pend isoPending
	raw := ""
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, isoPendingKey(netID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if json.Unmarshal([]byte(raw), &pend) != nil || pend.TestID != ir.TestID {
		return nil // resposta de um pedido antigo
	}
	pend.Done = true
	if err := setJSON(ctx, tx, isoPendingKey(netID), pend); err != nil {
		return err
	}
	if ir.Error != "" {
		return nil // não rodou: a tela mostra o erro da interface
	}
	subnet, gwIP, gwMAC, err := e.mainRouter(ctx, tx, netID)
	if err != nil {
		return err
	}
	state := guestState(&det, subnet, gwMAC)
	if checkGuestWiFi(&det, state, pend.GuestName) != nil {
		return nil // trocou de Wi-Fi depois da verificação: a tela mostra em qual está
	}
	same := state == GuestStateMain || state == GuestStateSame
	got := map[string]proto.IsolationTargetResult{}
	for _, r := range ir.Targets {
		got[r.IP] = r
	}
	var rows []IsolationRow
	tested, reachable := 0, 0
	var leaks []map[string]any
	for _, t := range pend.Targets {
		if state == GuestStateMain && t.IP == gwIP {
			continue // o roteador é o mesmo das duas redes: o visitante sempre o alcança
		}
		r := got[t.IP]
		if r.Online != nil {
			t.Online = *r.Online
		}
		macs, err := knownMACs(ctx, tx, t)
		if err != nil {
			return err
		}
		row := IsolationRow{IP: t.IP, DeviceID: t.DeviceID, Router: t.Router, Ping: r.Ping, Open: r.Open}
		row.Verdict, row.ARP = isoVerdict(r, macs, state)
		for _, p := range t.Ports {
			skipped := false
			for _, s := range r.Skipped {
				skipped = skipped || s == p
			}
			if !skipped {
				row.Tested = append(row.Tested, p)
			}
		}
		if row.Verdict == VerdictBlocked && !t.Router && !t.Online {
			row.Verdict = VerdictOffline
		}
		if row.Verdict != VerdictOffline {
			tested++
		}
		if row.Verdict == VerdictReached {
			reachable++
			name := ""
			if t.DeviceID != "" {
				_ = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(custom_name,''), NULLIF(detected_name,''), NULLIF(detected_hostname,''),
					NULLIF(vendor,''), '') FROM devices WHERE id = ?`, t.DeviceID).Scan(&name)
			}
			leaks = append(leaks, map[string]any{"ip": t.IP, "device_id": t.DeviceID, "name": name, "router": t.Router, "ping": r.Ping, "arp": row.ARP,
				"ports": r.Open})
		}
		rows = append(rows, row)
	}
	result := IsolationIsolated
	switch {
	case tested == 0:
		result = IsolationInconclusive
	case reachable > 0:
		result = IsolationLeaks
	}
	details, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO isolation_tests (network_id, agent_id, test_id, guest_name, interface, guest_subnet,
		guest_gateway_mac, started_at, finished_at, result, tested, reachable, same_subnet, details_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, netID, agentID, ir.TestID, pend.GuestName, ir.Interface, ir.GuestSubnet,
		ir.GuestGatewayMAC, store.FormatTime(time.UnixMilli(ir.StartedAt)), store.FormatTime(time.UnixMilli(ir.FinishedAt)), result,
		tested, reachable, boolInt(same), string(details)); err != nil {
		return err
	}
	if result == IsolationInconclusive {
		return nil
	}
	now := e.nowStr()
	ran := map[string]bool{ranKey("", RuleGuestLeak, "*"): true}
	var all []found
	if result == IsolationLeaks {
		c := "alta"
		if same {
			c = "media"
		}
		all = append(all, found{rule: RuleGuestLeak, spec: findingSpec{Severity: sev("alta"), Confidence: conf(c), Source: "guest",
			Detail: map[string]any{"guest_name": pend.GuestName, "guest_subnet": ir.GuestSubnet, "same_subnet": same, "leaks": leaks}}})
	}
	if _, _, err := saveFindings(ctx, tx, netID, all, ran, func(device string) bool { return device == "" }, now); err != nil {
		return err
	}
	// Teste feito: o "não se aplica" do Guia deixa de valer.
	_, err = tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, guestNAKey(netID))
	return err
}

// knownMACs são todos os MACs já vistos do aparelho (um registro pode ter mais
// de uma placa).
func knownMACs(ctx context.Context, tx *sql.Tx, t isoTarget) ([]string, error) {
	var out []string
	if t.MAC != "" {
		out = append(out, t.MAC)
	}
	rows, err := tx.QueryContext(ctx, `SELECT mac FROM device_macs WHERE device_id = ?`, t.DeviceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Isolation monta a tela Rede de visitantes.
func (e *Engine) Isolation(ctx context.Context, networkID string) (*IsolationView, error) {
	v := &IsolationView{}
	subnet, _, gwMAC, err := e.mainRouter(ctx, e.db, networkID)
	if err != nil {
		return nil, err
	}
	v.MainSubnet = subnet
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND COALESCE(d.current_ip,'') <> '' AND `+notAgent, networkID).Scan(&v.Targets); err != nil {
		return nil, err
	}
	var det GuestDetect
	if ok, err := e.getJSON(ctx, isoDetectKey(networkID), &det); err != nil {
		return nil, err
	} else if ok {
		det.State = guestState(&det, subnet, gwMAC)
		v.Detect = &det
	}
	var pend isoPending
	if ok, err := e.getJSON(ctx, isoPendingKey(networkID), &pend); err != nil {
		return nil, err
	} else if ok {
		v.GuestName = pend.GuestName
		if at, err := store.ParseTime(pend.At); err == nil && !pend.Done && e.now().Sub(at) < isoPendingTTL {
			v.Running = true
		}
	}
	var na GuestNA
	if ok, err := e.getJSON(ctx, guestNAKey(networkID), &na); err != nil {
		return nil, err
	} else if ok {
		v.NA = &na
	}
	var t IsolationTestView
	var same int
	var details string
	err = e.db.QueryRowContext(ctx, `SELECT id, test_id, guest_name, interface, guest_subnet, guest_gateway_mac, started_at, finished_at,
		result, tested, reachable, same_subnet, details_json FROM isolation_tests WHERE network_id = ? ORDER BY id DESC LIMIT 1`, networkID).
		Scan(&t.ID, &t.TestID, &t.GuestName, &t.Interface, &t.GuestSubnet, &t.GuestGatewayMAC, &t.StartedAt, &t.FinishedAt, &t.Result,
			&t.Tested, &t.Reachable, &same, &details)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		t.SameSubnet = same == 1
		if err := json.Unmarshal([]byte(details), &t.Rows); err != nil {
			return nil, err
		}
		v.Last = &t
	}
	return v, nil
}

// SetGuestNA grava (reason != "") ou apaga o "não tem rede de visitantes".
func (e *Engine) SetGuestNA(ctx context.Context, networkID, reason, by string) error {
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		if reason == "" {
			_, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, guestNAKey(networkID))
			return err
		}
		return setJSON(ctx, tx, guestNAKey(networkID), GuestNA{At: e.nowStr(), Reason: reason, By: by})
	})
}
