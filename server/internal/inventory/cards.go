package inventory

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Aparelho com mais de uma placa de rede (decisão do André, 2026-12-21).
//
// Um Linux com cabo e Wi-Fi na mesma rede responde pelos dois IPs com as duas
// placas. É um sinal de máquina única, mas não uma prova (um repetidor também
// responde por outros), então o app só sugere juntar. Depois de juntado, o
// registro tem uma placa principal (devices.current_ip/current_mac) e as outras em
// device_cards, com presença, portas e riscos somados.

// WhyCards é o motivo da sugestão que vem desse sinal.
const WhyCards = "cards"

// overlapMinScans: com o sinal num sentido só (as duas placas respondem por um
// dos IPs, mas não pelo outro), quantas varreduras até sugerir.
const overlapMinScans = 3

// deviceAddrs são os endereços onde achar cada aparelho: o principal e os das
// outras placas presentes.
const deviceAddrs = `(SELECT id AS device_id, current_ip AS ip, ports_checked_ip AS checked_ip, 1 AS main
		FROM devices WHERE COALESCE(current_ip,'') <> ''
	UNION ALL SELECT c.device_id, c.ip, c.ports_checked_ip, 0 FROM device_cards c JOIN devices x ON x.id = c.device_id
		WHERE c.present = 1 AND c.ip <> COALESCE(x.current_ip,''))`

// Card é outra placa de rede de um aparelho.
type Card struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	PrivateMAC bool   `json:"private_mac"`
	Present    bool   `json:"present"`
}

// cardRow é uma placa como o motor lê.
type cardRow struct {
	mac, ip, lastSeen, checkedIP string
	present                      bool
	missed                       int
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// cardsWhere lê as placas extras por aparelho.
func cardsWhere(ctx context.Context, q queryer, where string, args ...any) (map[string][]cardRow, error) {
	// where vem só de constantes deste pacote; os valores vão por parâmetro.
	rows, err := q.QueryContext(ctx, `SELECT c.device_id, c.mac, c.ip, c.last_seen_at, COALESCE(c.ports_checked_ip,''), c.present, c.missed_scans
		FROM device_cards c JOIN devices d ON d.id = c.device_id JOIN routers r ON r.id = d.router_id
		WHERE d.merged_into IS NULL AND `+where+` ORDER BY c.mac`, args...) //nolint:gosec // G202: sem entrada externa no SQL
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]cardRow{}
	for rows.Next() {
		var id string
		var c cardRow
		if err := rows.Scan(&id, &c.mac, &c.ip, &c.lastSeen, &c.checkedIP, &c.present, &c.missed); err != nil {
			return nil, err
		}
		out[id] = append(out[id], c)
	}
	return out, rows.Err()
}

func isPrivateMAC(mac string) bool {
	b, _ := strconv.ParseUint(mac[:min(2, len(mac))], 16, 8)
	return b&2 != 0
}

// addr é um endereço conhecido de um aparelho com várias placas.
type addr struct {
	owner   *deviceRow
	mac, ip string
}

// cardAddrs lista os endereços dos aparelhos com mais de uma placa.
func cardAddrs(all []*deviceRow, cards map[string][]cardRow) []addr {
	var out []addr
	for _, r := range all {
		if len(cards[r.id]) == 0 {
			continue
		}
		out = append(out, addr{r, r.mac, r.ip})
		for _, c := range cards[r.id] {
			out = append(out, addr{r, c.mac, c.ip})
		}
	}
	return out
}

// bindCards liga os IPs da rodada às placas já conhecidas. Devolve o aparelho de
// cada IP ligado; o resto segue a regra dos demais aparelhos.
func (e *Engine) bindCards(devs []proto.ScanDevice, all []*deviceRow, addrs []addr) map[string]*deviceRow {
	bound := map[string]*deviceRow{}
	if len(addrs) == 0 {
		return bound
	}
	byMAC := map[string]*deviceRow{}
	for _, a := range addrs {
		byMAC[a.mac] = a.owner
	}
	inRound := map[string]int{}
	for i := range devs {
		inRound[devs[i].MAC]++
	}
	// Endereço já conhecido. O IP de uma placa que só a outra respondeu, ou visto
	// sem MAC, continua sendo da placa dele.
	for i := range devs {
		d := &devs[i]
		for _, a := range addrs {
			if a.ip != d.IP {
				continue
			}
			if a.mac != d.MAC && inRound[a.mac] == 0 && (d.MAC == "" || byMAC[d.MAC] == a.owner) {
				inRound[d.MAC]--
				inRound[a.mac]++
				e.setMAC(d, a.mac)
			}
			if a.mac == d.MAC {
				bound[d.IP] = a.owner
			}
		}
	}
	// Placa que trocou de IP: só quando não há outro candidato ao MAC (uma
	// máquina virtual em bridge usa o mesmo).
	for i := range devs {
		d := &devs[i]
		o := byMAC[d.MAC]
		if o == nil || bound[d.IP] != nil || inRound[d.MAC] != 1 {
			continue
		}
		if !slices.ContainsFunc(all, func(r *deviceRow) bool { return r != o && r.mac == d.MAC && r.state != StateAbsent }) {
			bound[d.IP] = o
		}
	}
	return bound
}

// cardSeen é uma placa extra que respondeu na rodada.
type cardSeen struct {
	owner *deviceRow
	dev   proto.ScanDevice
}

// foldCards deixa um só IP por aparelho para o upsert (o da placa principal, se
// ela respondeu) e separa as outras placas. Com a principal calada, outra que
// respondeu assume o lugar dela, sem evento: o aparelho é o mesmo.
func (e *Engine) foldCards(ctx context.Context, tx *sql.Tx, p *macPlan, bound map[string]*deviceRow, cards map[string][]cardRow) error {
	groups := map[string][]int{}
	var order []*deviceRow
	for i := range p.devices {
		if o := bound[p.devices[i].IP]; o != nil {
			if groups[o.id] == nil {
				order = append(order, o)
			}
			groups[o.id] = append(groups[o.id], i)
		}
	}
	drop := map[int]bool{}
	for _, o := range order {
		idx := groups[o.id]
		at := slices.IndexFunc(idx, func(i int) bool { return p.devices[i].MAC == o.mac })
		main := &p.devices[idx[max(at, 0)]]
		if at < 0 {
			k := slices.IndexFunc(cards[o.id], func(c cardRow) bool { return c.mac == main.MAC })
			if k < 0 {
				continue
			}
			if err := promoteCard(ctx, tx, o, cards[o.id][k]); err != nil {
				return err
			}
		}
		p.assign[main.IP] = o
		p.reserved[o.id] = true
		for _, i := range idx {
			d := &p.devices[i]
			if d == main {
				continue
			}
			drop[i] = true
			fillSignals(main, d)
			if d.MAC != main.MAC {
				p.cards = append(p.cards, cardSeen{o, *d})
			}
		}
	}
	var keep []proto.ScanDevice
	for i := range p.devices {
		if !drop[i] {
			keep = append(keep, p.devices[i])
		}
	}
	p.devices = keep
	return nil
}

// fillSignals completa o que só a outra placa respondeu (nome, serviços).
func fillSignals(main, other *proto.ScanDevice) {
	if main.MDNS == nil {
		main.MDNS = other.MDNS
	}
	if main.SSDP == nil {
		main.SSDP = other.SSDP
	}
	if main.NetBIOS == nil {
		main.NetBIOS = other.NetBIOS
	}
	if main.WSD == nil {
		main.WSD = other.WSD
	}
	if main.RTTMs == 0 {
		main.RTTMs = other.RTTMs
	}
	main.Sources = slices.Clone(main.Sources)
	for _, s := range other.Sources {
		if !slices.Contains(main.Sources, s) {
			main.Sources = append(main.Sources, s)
		}
	}
}

// promoteCard faz da placa c a principal de o; a principal de antes vira extra.
func promoteCard(ctx context.Context, tx *sql.Tx, o *deviceRow, c cardRow) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_cards WHERE device_id = ? AND mac = ?`, o.id, c.mac); err != nil {
		return err
	}
	if o.mac != "" && o.ip != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_cards (device_id, mac, ip, present, missed_scans, last_seen_at, ports_checked_ip)
			SELECT id, current_mac, current_ip, presence_state <> 'absent', missed_scans, last_seen_at, ports_checked_ip FROM devices WHERE id = ?`,
			o.id); err != nil {
			return err
		}
	}
	o.ip, o.mac = c.ip, c.mac
	_, err := tx.ExecContext(ctx, `UPDATE devices SET current_ip = ?, current_mac = ?, ports_checked_ip = ? WHERE id = ?`,
		c.ip, c.mac, nullStr(c.checkedIP), o.id)
	return err
}

// applyCards grava as placas extras vistas e, na varredura ativa, conta a falta
// das que não responderam. A ausência de uma placa não é evento: o aparelho
// continua presente pela outra.
func (e *Engine) applyCards(ctx context.Context, tx *sql.Tx, r *round, swept bool) error {
	for i := range r.macs.cards {
		c := &r.macs.cards[i]
		var oldIP string
		if err := tx.QueryRowContext(ctx, `SELECT ip FROM device_cards WHERE device_id = ? AND mac = ?`, c.owner.id, c.dev.MAC).
			Scan(&oldIP); err != nil {
			return err
		}
		if oldIP != c.dev.IP {
			r.log.Changed++
			if err := insertHistory(ctx, tx, c.owner.id, r.created, r.observed, OriginScan, EventChanged, "ip", oldIP, c.dev.IP, r.ref); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE device_cards SET ip = ?, present = 1, missed_scans = 0, last_seen_at = ?
			WHERE device_id = ? AND mac = ?`, c.dev.IP, r.observed, c.owner.id, c.dev.MAC); err != nil {
			return err
		}
		if err := e.linkMAC(ctx, tx, c.owner.id, &c.dev, "first_seen", r.observed); err != nil {
			return err
		}
	}
	if !swept {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE device_cards SET missed_scans = missed_scans + 1,
		present = CASE WHEN missed_scans + 1 >= ? THEN 0 ELSE present END
		WHERE last_seen_at < ? AND device_id IN (SELECT id FROM devices WHERE router_id = ? AND merged_into IS NULL)`,
		AbsentAfter, r.observed, r.routerID)
	return err
}

// answers são os MACs que responderam por cada IP, antes de chooseMACs.
func answers(devs []proto.ScanDevice) map[string][]string {
	out := map[string][]string{}
	for i := range devs {
		if d := &devs[i]; len(d.AltMACs) > 0 {
			out[d.IP] = append([]string{d.MAC}, d.AltMACs...)
		}
	}
	return out
}

// saveOverlaps guarda os IPs que duas placas responderam nesta rodada.
func saveOverlaps(ctx context.Context, tx *sql.Tx, r *round, gatewayMAC string) error {
	for i := range r.macs.seen {
		d := &r.macs.seen[i]
		macs := r.macs.answers[d.IP]
		if !slices.ContainsFunc(macs, func(m string) bool { return strings.EqualFold(m, d.MAC) }) {
			continue
		}
		for _, m := range macs {
			if m = strings.ToLower(m); m == "" || m == d.MAC || strings.EqualFold(m, gatewayMAC) || strings.EqualFold(d.MAC, gatewayMAC) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mac_overlaps (router_id, owner_mac, other_mac, owner_ip, first_seen_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(router_id, owner_mac, other_mac) DO UPDATE SET
				owner_ip = excluded.owner_ip, last_seen_at = excluded.last_seen_at,
				seen_count = seen_count + (last_seen_at < excluded.last_seen_at)`,
				r.routerID, d.MAC, m, d.IP, r.observed, r.observed); err != nil {
				return err
			}
		}
	}
	return nil
}

// cardCand é um registro candidato à sugestão de juntar placas.
type cardCand struct {
	id, router, ip, mac, first string
	rank                       int // decisões do cliente: quem tem mais fica
	gateway                    bool
	cards                      []cardRow
}

func (c *cardCand) macs() []string {
	out := []string{c.mac}
	for _, x := range c.cards {
		out = append(out, x.mac)
	}
	return out
}

func (c *cardCand) has(mac, ip string) bool {
	return (c.mac == mac && c.ip == ip) || slices.ContainsFunc(c.cards, func(x cardRow) bool { return x.mac == mac && x.ip == ip })
}

type overlap struct {
	router, owner, other, ip string
	count                    int
	// passing: visto poucas vezes e já não acontece mais (conflito de IP na troca
	// do DHCP). Não serve de indício de repetidor.
	passing bool
}

// cardSuggestions sugere juntar registros que parecem placas da mesma máquina.
// MAC igual não conta: são quase sempre máquinas virtuais, cada uma com seu IP.
func (e *Engine) cardSuggestions(ctx context.Context, networkID string, rejects map[[2]string]bool) ([]MergeSuggestion, error) {
	cards, err := cardsWhere(ctx, e.db, `r.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, d.router_id, COALESCE(d.current_ip,''), d.current_mac, d.first_seen_at, d.is_gateway,
		CASE p.status WHEN 'unrecognized' THEN 4 WHEN 'authorized' THEN 2 ELSE 0 END + (COALESCE(d.custom_name,'') <> '')
		FROM devices d JOIN routers r ON r.id = d.router_id LEFT JOIN device_approvals p ON p.device_id = d.id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND COALESCE(d.current_mac,'') <> '' AND d.presence_state <> 'absent'
		AND `+notAgent, networkID)
	if err != nil {
		return nil, err
	}
	byMAC := map[string][]*cardCand{} // roteador|MAC
	for rows.Next() {
		c := &cardCand{}
		if err := rows.Scan(&c.id, &c.router, &c.ip, &c.mac, &c.first, &c.gateway, &c.rank); err != nil {
			_ = rows.Close()
			return nil, err
		}
		c.cards = cards[c.id]
		for _, m := range c.macs() {
			byMAC[c.router+"|"+m] = append(byMAC[c.router+"|"+m], c)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = e.db.QueryContext(ctx, `SELECT o.router_id, o.owner_mac, o.other_mac, o.owner_ip, o.seen_count,
		o.seen_count < ? AND (SELECT COUNT(*) FROM scans s WHERE s.router_id = o.router_id AND s.swept = 1 AND s.applied = 1
			AND s.observed_at > o.last_seen_at) >= ?
		FROM mac_overlaps o
		JOIN routers r ON r.id = o.router_id WHERE r.network_id = ? ORDER BY o.router_id, o.owner_mac, o.other_mac`,
		overlapMinScans, overlapMinScans, networkID)
	if err != nil {
		return nil, err
	}
	var list []overlap
	dir := map[string]overlap{}
	peers := map[string]map[string]bool{}
	for rows.Next() {
		var o overlap
		if err := rows.Scan(&o.router, &o.owner, &o.other, &o.ip, &o.count, &o.passing); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if o.passing {
			continue
		}
		list = append(list, o)
		dir[o.router+"|"+o.owner+"|"+o.other] = o
		for _, p := range [][2]string{{o.owner, o.other}, {o.other, o.owner}} {
			k := o.router + "|" + p[0]
			if peers[k] == nil {
				peers[k] = map[string]bool{}
			}
			peers[k][p[1]] = true
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Com o MAC em vários registros (máquinas virtuais), vale o do IP; sem isso, ninguém.
	pick := func(router, mac, ip string) *cardCand {
		cs := byMAC[router+"|"+mac]
		for _, c := range cs {
			if ip != "" && c.has(mac, ip) {
				return c
			}
		}
		if len(cs) == 1 {
			return cs[0]
		}
		return nil
	}
	out := []MergeSuggestion{}
	done := map[[2]string]bool{}
	for _, o := range list {
		back, both := dir[o.router+"|"+o.other+"|"+o.owner]
		single := len(peers[o.router+"|"+o.owner]) == 1 && len(peers[o.router+"|"+o.other]) == 1
		if !both && (!single || o.count < overlapMinScans) {
			continue
		}
		a, b := pick(o.router, o.owner, o.ip), pick(o.router, o.other, back.ip)
		if a == nil || b == nil || a == b || a.gateway || b.gateway {
			continue
		}
		if keepFirst(b, a) {
			a, b = b, a
		}
		pair := [2]string{a.id, b.id}
		if done[pair] || rejects[pair] || rejects[[2]string{b.id, a.id}] {
			continue
		}
		done[pair] = true
		conf := "medium"
		if both && single {
			conf = "high"
		}
		out = append(out, MergeSuggestion{OldID: a.id, NewID: b.id, Score: 5, Why: []string{WhyCards}, Confidence: conf})
	}
	return out, nil
}

// keepFirst diz se a deve ficar no lugar de b: decisões do cliente, depois o mais
// antigo, depois o menor IP.
func keepFirst(a, b *cardCand) bool {
	switch {
	case a.rank != b.rank:
		return a.rank > b.rank
	case a.first != b.first:
		return a.first < b.first
	case ipKey(a.ip) != ipKey(b.ip):
		return ipKey(a.ip) < ipKey(b.ip)
	}
	return a.id < b.id
}

// overlapping diz se as placas de dois registros já responderam uma pela outra.
func overlapping(ctx context.Context, tx *sql.Tx, a, b string) (bool, error) {
	const macs = `(SELECT current_mac FROM devices WHERE id = ? UNION SELECT mac FROM device_cards WHERE device_id = ?)`
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mac_overlaps o
		WHERE o.router_id = (SELECT router_id FROM devices WHERE id = ?)
		AND ((o.owner_mac IN `+macs+` AND o.other_mac IN `+macs+`) OR (o.owner_mac IN `+macs+` AND o.other_mac IN `+macs+`))`,
		a, a, a, b, b, b, b, a, a).Scan(&n)
	return n > 0, err
}

// mainCard é a situação da placa principal de um registro.
type mainCard struct {
	cardRow
	state   string
	latency sql.NullFloat64
}

func loadMain(ctx context.Context, tx *sql.Tx, id string) (m mainCard, err error) {
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(current_mac,''), COALESCE(current_ip,''), last_seen_at, COALESCE(ports_checked_ip,''),
		missed_scans, presence_state, last_latency_ms FROM devices WHERE id = ?`, id).
		Scan(&m.mac, &m.ip, &m.lastSeen, &m.checkedIP, &m.missed, &m.state, &m.latency)
	m.present = m.state != StateAbsent
	return m, err
}

// joinCards roda depois de juntar from em to quando os dois são a mesma máquina:
// todas as placas ficam em to. A principal continua sendo a de to, se presente.
func joinCards(ctx context.Context, tx *sql.Tx, from, to string, fromMain, toMain mainCard) error {
	extra, err := func() (out []cardRow, err error) {
		rows, err := tx.QueryContext(ctx, `SELECT mac, ip, last_seen_at, COALESCE(ports_checked_ip,''), present, missed_scans
			FROM device_cards WHERE device_id IN (?, ?) ORDER BY device_id = ?, mac`, from, to, to)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var c cardRow
			if err := rows.Scan(&c.mac, &c.ip, &c.lastSeen, &c.checkedIP, &c.present, &c.missed); err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return err
	}
	// A mesma placa nos dois registros: vale a vista por último e, no empate, a do
	// registro novo (last_seen_at de to pode ter vindo de outra placa já juntada).
	var all []cardRow
	for _, c := range append([]cardRow{fromMain.cardRow, toMain.cardRow}, extra...) {
		if c.mac == "" || c.ip == "" {
			continue
		}
		if i := slices.IndexFunc(all, func(x cardRow) bool { return x.mac == c.mac }); i < 0 {
			all = append(all, c)
		} else if c.lastSeen > all[i].lastSeen {
			all[i] = c
		}
	}
	if len(all) == 0 {
		return nil
	}
	if i := slices.IndexFunc(all, func(c cardRow) bool { return c.mac == toMain.mac }); i > 0 {
		all[0], all[i] = all[i], all[0]
	}
	main := all[max(slices.IndexFunc(all, func(c cardRow) bool { return c.present }), 0)]
	state := toMain.state
	if state == StateAbsent {
		state = fromMain.state
	}
	latency := toMain.latency
	if main.mac != toMain.mac || !latency.Valid {
		latency = fromMain.latency
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET current_ip = ?, current_mac = ?, presence_state = ?, missed_scans = ?,
		last_latency_ms = ?, ports_checked_ip = ? WHERE id = ?`,
		main.ip, main.mac, state, main.missed, latency, nullStr(main.checkedIP), to); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_cards WHERE device_id IN (?, ?)`, from, to); err != nil {
		return err
	}
	for _, c := range all {
		if c.mac == main.mac {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_cards (device_id, mac, ip, present, missed_scans, last_seen_at, ports_checked_ip)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, to, c.mac, c.ip, b2i(c.present), c.missed, c.lastSeen, nullStr(c.checkedIP)); err != nil {
			return err
		}
	}
	return nil
}
