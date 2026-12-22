package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Estados de port_states.state (asset_ports do original).
const (
	PortOpen   = "open"
	PortClosed = "closed"
	PortMiss1  = "miss1" // UDP: 1 sondagem sem resposta, ainda conta como aberta
)

// Chaves de settings com a última lista de portas testada. Porta que entra na
// lista agora e aparece aberta num aparelho sem registro é gravada sem evento
// (baseline de lista nova, como no RecordPortRun do original).
const (
	settingTestedTCP = "probe_tested_tcp"
	settingTestedUDP = "probe_tested_udp"
)

func openish(state string) bool { return state == PortOpen || state == PortMiss1 }

type portCtx struct {
	tx                 *sql.Tx
	deviceID           string
	created, observed  string
	ref                string
	newTCP, newUDP     map[int]bool // portas que entraram agora na lista testada
	openEvents, silent int
	closeEvents        int
}

// ProbeLog são os fatos de uma sondagem para o log da sessão
// (probe_runs.log_json), os números do RecordPortRun da v0.8.5: "Portas
// (diária): 22 aparelhos sondados em 95,9 s, 92 portas abertas (24 UDP que
// responderam); 11 abriram, 6 fecharam desde a última vez; 2 não
// responderam (ignorados)."
type ProbeLog struct {
	// Kind: "daily" quando a rodada cobriu todos os aparelhos online do
	// agente, "new" quando só os novos ou com IP novo.
	Kind string `json:"kind"`
	// Mode é o modo da sondagem (quick, standard ou deep).
	Mode       string `json:"mode"`
	Checked    int    `json:"checked"`
	DurationMS int64  `json:"duration_ms"`
	Open       int    `json:"open"`     // TCP abertas + UDP que responderam
	UDPOpen    int    `json:"udp_open"` // UDP que responderam
	Opened     int    `json:"opened"`
	Closed     int    `json:"closed"`
	Silent     int    `json:"silent"`  // portas da lista nova gravadas sem aviso
	Skipped    int    `json:"skipped"` // aparelhos que não responderam a nada
}

func (e *Engine) applyProbe(ctx context.Context, tx *sql.Tx, agentID, resultID string, observedAt time.Time, pr *proto.ProbeResult) error {
	observed := store.FormatTime(observedAt)
	created := e.nowStr()
	newTCP, err := newPorts(ctx, tx, settingTestedTCP, pr.TCPPorts)
	if err != nil {
		return err
	}
	newUDP, err := newPorts(ctx, tx, settingTestedUDP, pr.UDPPorts)
	if err != nil {
		return err
	}

	var online int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id
		WHERE d.merged_into IS NULL AND d.presence_state IN ('new','online') AND d.router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?)`, agentID).Scan(&online); err != nil {
		return err
	}
	plog := ProbeLog{Kind: "new", Mode: cmp.Or(pr.Mode, proto.ProbeModeQuick), Checked: len(pr.Targets)}
	if len(pr.Targets) >= online {
		plog.Kind = "daily"
	}
	if pr.FinishedAt > pr.StartedAt && pr.StartedAt > 0 {
		plog.DurationMS = pr.FinishedAt - pr.StartedAt
	}
	responsive, totalOpen, silent := 0, 0, 0
	// Um aparelho com várias placas tem vários alvos: as portas são somadas.
	hosts := map[string]*probedHost{}
	var order []string
	for i := range pr.Targets {
		t := &pr.Targets[i]
		// Aparelho que não respondeu a nada: nada muda (paridade v0.8.5).
		if !t.Responsive {
			continue
		}
		responsive++
		totalOpen += len(t.TCPOpen)
		for _, u := range t.UDP {
			if u.State == proto.UDPOpen {
				plog.UDPOpen++
			}
		}
		dev, err := e.deviceByIP(ctx, tx, agentID, t.IP)
		if err != nil {
			return err
		}
		if dev == "" {
			e.log.Warn("PROBE_RESULT para IP sem aparelho no inventário; ignorado", "ip", t.IP, "result_id", resultID)
			continue
		}
		h := hosts[dev]
		if h == nil {
			h = &probedHost{}
			hosts[dev] = h
			order = append(order, dev)
		}
		h.add(t)
	}
	for _, dev := range order {
		h := hosts[dev]
		pc := &portCtx{tx: tx, deviceID: dev, created: created, observed: observed, ref: "probe:" + resultID,
			newTCP: newTCP, newUDP: newUDP}
		missing, err := h.missing(ctx, tx, dev)
		if err != nil {
			return err
		}
		tcp, udp := pr.TCPPorts, pr.UDPPorts
		if missing {
			// Faltou a resposta de uma placa: dá para dizer o que abriu, não o que fechou.
			tcp = slices.DeleteFunc(slices.Clone(tcp), func(p int) bool { return !slices.Contains(h.tcp, p) })
			udp = slices.DeleteFunc(slices.Clone(udp), func(p int) bool {
				return !slices.ContainsFunc(h.udp, func(u proto.ProbeUDP) bool { return u.Port == p && u.State == proto.UDPOpen })
			})
		}
		if err := pc.applyTCP(ctx, tcp, h.tcp); err != nil {
			return err
		}
		if err := pc.applyUDP(ctx, udp, h.udp); err != nil {
			return err
		}
		silent += pc.silent
		plog.Opened += pc.openEvents
		plog.Closed += pc.closeEvents
		for _, ip := range h.ips {
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET ports_checked_at = ?,
				ports_checked_ip = CASE WHEN current_ip = ? THEN ? ELSE ports_checked_ip END WHERE id = ?`, observed, ip, ip, dev); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE device_cards SET ports_checked_ip = ip WHERE device_id = ? AND ip = ?`, dev, ip); err != nil {
				return err
			}
		}
	}
	if err := saveTested(ctx, tx, settingTestedTCP, pr.TCPPorts); err != nil {
		return err
	}
	if err := saveTested(ctx, tx, settingTestedUDP, pr.UDPPorts); err != nil {
		return err
	}
	plog.Open = totalOpen + plog.UDPOpen
	plog.Silent = silent
	plog.Skipped = len(pr.Targets) - responsive
	logJSON, err := json.Marshal(plog)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO probe_runs (agent_id, result_id, probe_id, catalog, started_at, finished_at, observed_at,
		targets, responsive, open_count, silent_baseline, log_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agentID, resultID, nullStr(pr.ProbeID), nullStr(pr.Catalog), msTime(pr.StartedAt), msTime(pr.FinishedAt), observed,
		len(pr.Targets), responsive, totalOpen, silent, string(logJSON)); err != nil {
		return err
	}
	return refreshLastScanSummary(ctx, tx, agentID)
}

// refreshLastScanSummary regrava tipos e portas abertas na última rodada de
// cada roteador do agente quando a sondagem termina (como o RecordPortRun do
// original), para o cartão "Portas abertas" refletir a sondagem.
func refreshLastScanSummary(ctx context.Context, tx *sql.Tx, agentID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT router_id FROM agent_scopes WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	var routers []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		routers = append(routers, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range routers {
		types, ports, err := routerSummary(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scans SET type_count = ?, open_ports = ?
			WHERE id = (SELECT id FROM scans WHERE router_id = ? AND applied = 1 ORDER BY observed_at DESC, id DESC LIMIT 1)`,
			types, ports, id); err != nil {
			return err
		}
	}
	return nil
}

// probedHost soma as respostas das placas de um aparelho.
type probedHost struct {
	ips []string
	tcp []int
	udp []proto.ProbeUDP
}

func (h *probedHost) add(t *proto.ProbeTarget) {
	h.ips = append(h.ips, t.IP)
	for _, p := range t.TCPOpen {
		if !slices.Contains(h.tcp, p) {
			h.tcp = append(h.tcp, p)
		}
	}
	for _, u := range t.UDP {
		i := slices.IndexFunc(h.udp, func(x proto.ProbeUDP) bool { return x.Port == u.Port })
		switch {
		case i < 0:
			h.udp = append(h.udp, u)
		case u.State == proto.UDPOpen && (h.udp[i].State != proto.UDPOpen || u.Misses < h.udp[i].Misses):
			h.udp[i] = u
		}
	}
}

// missing diz se alguma placa presente do aparelho não respondeu à sondagem.
func (h *probedHost) missing(ctx context.Context, tx *sql.Tx, dev string) (bool, error) {
	var cards int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT a.ip) FROM `+deviceAddrs+` a WHERE a.device_id = ?`, dev).Scan(&cards); err != nil {
		return false, err
	}
	return cards > len(h.ips), nil
}

// deviceByIP acha o aparelho com o IP nos roteadores cobertos pelo agente.
func (e *Engine) deviceByIP(ctx context.Context, tx *sql.Tx, agentID, ip string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT d.id FROM devices d JOIN `+deviceAddrs+` a ON a.device_id = d.id
		WHERE a.ip = ? AND d.merged_into IS NULL
		AND d.router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?)
		ORDER BY a.main DESC, d.last_seen_at DESC LIMIT 1`, ip, agentID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// newPorts devolve as portas de cur que não estavam na última lista testada.
// Sem lista anterior (primeira sondagem), nenhuma porta é "nova".
func newPorts(ctx context.Context, tx *sql.Tx, key string, cur []int) (map[int]bool, error) {
	var raw sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !raw.Valid) {
		return map[int]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	var prev []int
	if err := json.Unmarshal([]byte(raw.String), &prev); err != nil {
		return map[int]bool{}, nil //nolint:nilerr // setting corrompido: trata como sem lista anterior
	}
	out := map[int]bool{}
	for _, p := range cur {
		if !slices.Contains(prev, p) {
			out[p] = true
		}
	}
	return out, nil
}

// saveTested guarda a união das portas já testadas com as desta rodada: uma
// sondagem Rápida depois de uma Profunda não faz as portas extras voltarem a
// ser "novas" (a primeira abertura de porta nova entra sem aviso).
func saveTested(ctx context.Context, tx *sql.Tx, key string, ports []int) error {
	if len(ports) == 0 {
		return nil
	}
	var prev []int
	var raw sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw); err == nil && raw.Valid {
		_ = json.Unmarshal([]byte(raw.String), &prev) // corrompido: recomeça da rodada
	}
	all := slices.Clone(prev)
	for _, p := range ports {
		if !slices.Contains(all, p) {
			all = append(all, p)
		}
	}
	if len(all) == len(prev) && raw.Valid {
		return nil
	}
	data, _ := json.Marshal(all)
	_, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, string(data))
	return err
}

type portState struct {
	state  string
	misses int
	exists bool
}

func (pc *portCtx) load(ctx context.Context, proto string) (map[int]portState, error) {
	rows, err := pc.tx.QueryContext(ctx, `SELECT port, state, consecutive_misses FROM port_states WHERE device_id = ? AND proto = ?`,
		pc.deviceID, proto)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int]portState{}
	for rows.Next() {
		var p int
		var st portState
		if err := rows.Scan(&p, &st.state, &st.misses); err != nil {
			return nil, err
		}
		st.exists = true
		out[p] = st
	}
	return out, rows.Err()
}

func (pc *portCtx) set(ctx context.Context, proto string, port int, state string, misses int) error {
	var openAt any
	if state == PortOpen {
		openAt = pc.observed
	}
	_, err := pc.tx.ExecContext(ctx, `INSERT INTO port_states (device_id, proto, port, state, consecutive_misses, first_open_at, last_open_at, last_checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, proto, port) DO UPDATE SET state = excluded.state, consecutive_misses = excluded.consecutive_misses,
			first_open_at = COALESCE(first_open_at, excluded.first_open_at), last_open_at = COALESCE(excluded.last_open_at, last_open_at),
			last_checked_at = excluded.last_checked_at`,
		pc.deviceID, proto, port, state, misses, openAt, openAt, pc.observed)
	return err
}

func (pc *portCtx) event(ctx context.Context, kind, proto string, port int, oldV, newV string) error {
	return insertHistory(ctx, pc.tx, pc.deviceID, pc.created, pc.observed, OriginProbe, kind,
		fmt.Sprintf("%s/%s", proto, strconv.Itoa(port)), oldV, newV, pc.ref)
}

// opened grava a abertura: evento, exceto baseline de lista nova.
func (pc *portCtx) opened(ctx context.Context, proto string, port int, prev portState, isNew bool) error {
	if !prev.exists && isNew {
		pc.silent++
		return nil
	}
	pc.openEvents++
	return pc.event(ctx, EventPortOpened, proto, port, prev.state, PortOpen)
}

// applyTCP: aberta gera "abriu" se antes não estava aberta; porta que não
// aparece aberta e tinha registro vira fechada, com "fechou" se estava aberta.
func (pc *portCtx) applyTCP(ctx context.Context, tested, open []int) error {
	prev, err := pc.load(ctx, "tcp")
	if err != nil {
		return err
	}
	for _, p := range tested {
		st := prev[p]
		if slices.Contains(open, p) {
			if st.state != PortOpen {
				if err := pc.opened(ctx, "tcp", p, st, pc.newTCP[p]); err != nil {
					return err
				}
			}
			if err := pc.set(ctx, "tcp", p, PortOpen, 0); err != nil {
				return err
			}
			continue
		}
		if !st.exists {
			continue
		}
		if st.state == PortOpen {
			pc.closeEvents++
			if err := pc.event(ctx, EventPortClosed, "tcp", p, PortOpen, PortClosed); err != nil {
				return err
			}
		}
		if err := pc.set(ctx, "tcp", p, PortClosed, 0); err != nil {
			return err
		}
	}
	return nil
}

// applyUDP segue a regra de 2 falhas do original. O agente já guarda o estado
// por aparelho e manda open (com misses 0 ou 1) ou stopped_responding; serviço
// ausente da lista nunca respondeu do ponto de vista do agente, e aí vale a
// regra do servidor (aberta → miss1 → fechada).
func (pc *portCtx) applyUDP(ctx context.Context, tested []int, udp []proto.ProbeUDP) error {
	prev, err := pc.load(ctx, "udp")
	if err != nil {
		return err
	}
	byPort := map[int]proto.ProbeUDP{}
	for _, u := range udp {
		byPort[u.Port] = u
	}
	for _, p := range tested {
		st := prev[p]
		u, reported := byPort[p]
		var next string
		misses := 0
		switch {
		case reported && u.State == proto.UDPOpen && u.Misses == 0:
			next = PortOpen
		case reported && u.State == proto.UDPOpen:
			next, misses = PortMiss1, u.Misses
		case reported: // stopped_responding
			next, misses = PortClosed, u.Misses
		case st.state == PortOpen:
			next, misses = PortMiss1, 1
		case st.state == PortMiss1:
			next, misses = PortClosed, 2
		default:
			continue // nunca respondeu: nada a registrar
		}
		switch {
		case openish(next) && !openish(st.state):
			if err := pc.opened(ctx, "udp", p, st, pc.newUDP[p]); err != nil {
				return err
			}
		case next == PortClosed && openish(st.state):
			pc.closeEvents++
			if err := pc.event(ctx, EventPortClosed, "udp", p, st.state, PortClosed); err != nil {
				return err
			}
		}
		if next == PortClosed && !st.exists {
			continue
		}
		if err := pc.set(ctx, "udp", p, next, misses); err != nil {
			return err
		}
	}
	return nil
}
