package inventory

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Vários IPs com o mesmo MAC na mesma varredura (decisão do André, 2026-12-21).
//
// A v0.8.5 achava o aparelho só pelo MAC: com 3 IPs no mesmo MAC (um computador e
// suas máquinas virtuais em bridge no Wi-Fi), o registro trocava de IP a cada
// resposta ("IP alternando") e só o último IP era sondado. Aqui cada IP que
// respondeu é um aparelho: duplicar é visível e se resolve juntando; uma máquina
// escondida atrás de outra ninguém percebe.

// maxSameMAC é quantos IPs um MAC pode ter antes de ser tratado como proxy ARP
// (um equipamento que responde pelos outros), que não é separado.
const maxSameMAC = 8

// macPlan é o resultado da análise de uma rodada: os aparelhos a gravar e, para
// os MACs com vários IPs ou vários registros, qual registro é de cada IP.
type macPlan struct {
	devices []proto.ScanDevice
	// assign: IP → registro. Valor nil = aparelho novo.
	assign map[string]*deviceRow
	// foreign: IP → nomes vistos nesta rodada em outros IPs do mesmo MAC. O
	// registro que vem de versão antiga pode ter guardado o nome de outra máquina.
	foreign map[string]map[string]bool
	// reserved: registros já escolhidos, que não servem de candidato a outro.
	reserved map[string]bool
	// cards: outras placas de aparelhos já presentes na rodada (cards.go).
	cards []cardSeen
	// seen e answers: os IPs da rodada com o MAC escolhido e todos os que
	// responderam por eles.
	seen    []proto.ScanDevice
	answers map[string][]string
}

// planMACs decide, antes de gravar a rodada, a qual registro pertence cada IP
// quando o MAC sozinho não basta.
func (e *Engine) planMACs(ctx context.Context, tx *sql.Tx, routerID string, sc *proto.ScanScope) (*macPlan, error) {
	all, err := queryDevices(ctx, tx, `d.router_id = ? ORDER BY d.last_seen_at DESC, d.id`, routerID)
	if err != nil {
		return nil, err
	}
	devs := slices.Clone(sc.Devices)
	for i := range devs {
		devs[i].MAC = strings.ToLower(devs[i].MAC)
	}
	cards, err := cardsWhere(ctx, tx, `d.router_id = ?`, routerID)
	if err != nil {
		return nil, err
	}
	addrs := cardAddrs(all, cards)
	p := &macPlan{assign: map[string]*deviceRow{}, foreign: map[string]map[string]bool{}, reserved: map[string]bool{}, answers: answers(devs)}
	e.chooseMACs(devs, all, addrs)
	bound := e.bindCards(devs, all, addrs)
	p.seen = slices.Clone(devs)

	byMAC := map[string][]*proto.ScanDevice{}
	for i := range devs {
		if m := devs[i].MAC; m != "" {
			byMAC[m] = append(byMAC[m], &devs[i])
		}
	}
	drop := map[string]bool{}
	for mac, group := range byMAC {
		records, err := recordsOfMAC(ctx, tx, all, routerID, mac)
		if err != nil {
			return nil, err
		}
		kept := keepResponding(group, records)
		if len(kept) > 1 && (len(kept) > maxSameMAC || mac == strings.ToLower(sc.GatewayMAC)) {
			e.log.Info("um MAC responde por vários IPs; não separado", "mac", mac, "ips", len(kept))
			kept = []*proto.ScanDevice{keepOne(kept, records)}
		}
		for _, d := range group {
			if !slices.Contains(kept, d) {
				drop[d.IP] = true
			}
		}
		// Os endereços dos aparelhos com várias placas já têm dono.
		var free []*proto.ScanDevice
		for _, d := range kept {
			if bound[d.IP] == nil {
				free = append(free, d)
			}
		}
		others := slices.DeleteFunc(slices.Clone(records), func(r *deviceRow) bool { return len(cards[r.id]) > 0 })
		if len(free) > 0 && (len(kept) > 1 || len(records) > 1 || len(others) < len(records)) {
			p.match(free, others)
		}
	}
	for i := range devs {
		if !drop[devs[i].IP] {
			p.devices = append(p.devices, devs[i])
		}
	}
	if err := e.foldCards(ctx, tx, p, bound, cards); err != nil {
		return nil, err
	}
	return p, nil
}

// recordsOfMAC são os registros de all que já tiveram o MAC, na ordem de all.
func recordsOfMAC(ctx context.Context, tx *sql.Tx, all []*deviceRow, routerID, mac string) ([]*deviceRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT m.device_id FROM device_macs m JOIN devices d ON d.id = m.device_id
		WHERE m.mac = ? AND d.router_id = ? AND d.merged_into IS NULL`, mac, routerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	var out []*deviceRow
	for _, r := range all {
		if ids[r.id] {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// chooseMACs resolve os IPs respondidos por mais de uma placa. Um Linux com cabo
// e Wi-Fi na mesma rede responde pelos dois IPs com as duas placas: cada IP fica
// com uma placa diferente, de preferência a que já era dele.
func (e *Engine) chooseMACs(devs []proto.ScanDevice, all []*deviceRow, addrs []addr) {
	online := map[string]string{} // IP → MAC do registro presente
	for _, r := range all {
		if r.ip != "" && r.mac != "" && r.state != StateAbsent && online[r.ip] == "" {
			online[r.ip] = r.mac
		}
	}
	for _, a := range addrs {
		if a.owner.state != StateAbsent && online[a.ip] == "" {
			online[a.ip] = a.mac
		}
	}
	claimed := map[string]bool{}
	count := map[string]int{}
	var open []*proto.ScanDevice
	for i := range devs {
		d := &devs[i]
		count[d.MAC]++
		if len(d.AltMACs) == 0 {
			claimed[d.MAC] = true
		} else {
			open = append(open, d)
		}
	}
	free := func(d *proto.ScanDevice) []string {
		var out []string
		for _, m := range append([]string{d.MAC}, d.AltMACs...) {
			if m = strings.ToLower(m); !claimed[m] && !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
		return out
	}
	take := func(i int, mac string) {
		if mac != "" {
			e.setMAC(open[i], mac)
			claimed[mac] = true
		}
		open = slices.Delete(open, i, i+1)
	}
	for len(open) > 0 {
		// Primeiro quem só tem uma opção; depois quem já era dono do IP; por fim
		// a primeira resposta.
		i := slices.IndexFunc(open, func(d *proto.ScanDevice) bool { return len(free(d)) <= 1 })
		if i < 0 {
			i = slices.IndexFunc(open, func(d *proto.ScanDevice) bool { return slices.Contains(free(d), online[d.IP]) })
		}
		if i < 0 {
			i = 0
		}
		opts := free(open[i])
		switch own := online[open[i].IP]; {
		case slices.Contains(opts, own):
			take(i, own)
		case len(opts) > 0:
			take(i, opts[0])
		default:
			take(i, "")
		}
	}

	// Rodada em que só uma das placas respondeu, por dois IPs: o IP que tem um
	// registro presente com outro MAC, ausente desta rodada, continua com ele.
	inRound := map[string]bool{}
	owns := map[string]bool{} // MAC que respondeu no próprio IP
	for i := range devs {
		inRound[devs[i].MAC] = true
		if online[devs[i].IP] == devs[i].MAC {
			owns[devs[i].MAC] = true
		}
	}
	for i := range devs {
		d := &devs[i]
		own := online[d.IP]
		if count[d.MAC] > 1 && owns[d.MAC] && own != "" && own != d.MAC && !inRound[own] {
			e.setMAC(d, own)
		}
	}
}

// setMAC troca o MAC do aparelho visto e o que deriva dele.
func (e *Engine) setMAC(d *proto.ScanDevice, mac string) {
	if mac == d.MAC {
		return
	}
	d.MAC, d.Vendor = mac, ""
	d.PrivateMAC = isPrivateMAC(mac)
	if e.vendors != nil && !d.PrivateMAC {
		d.Vendor = e.vendors.Lookup(mac)
	}
}

// keepResponding tira do grupo os IPs que só estão na tabela ARP do kernel
// quando outro IP do mesmo MAC respondeu: é o endereço velho de quem trocou de
// IP. Fica quem já tem registro próprio com esse IP, ao lado de outros.
func keepResponding(group []*proto.ScanDevice, records []*deviceRow) []*proto.ScanDevice {
	if len(group) < 2 {
		return group
	}
	responded := func(d *proto.ScanDevice) bool {
		return slices.ContainsFunc(d.Sources, func(s string) bool { return s != proto.SourceARPTable })
	}
	any := slices.ContainsFunc(group, responded)
	var out []*proto.ScanDevice
	for _, d := range group {
		if responded(d) || ((len(records) > 1 || !any) && recordAt(records, d.IP) != nil) {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return group[:1]
	}
	return out
}

func recordAt(records []*deviceRow, ip string) *deviceRow {
	for _, r := range records {
		if r.ip == ip {
			return r
		}
	}
	return nil
}

func keepOne(group []*proto.ScanDevice, records []*deviceRow) *proto.ScanDevice {
	for _, d := range group {
		if d.IsGateway {
			return d
		}
	}
	for _, d := range group {
		if recordAt(records, d.IP) != nil {
			return d
		}
	}
	return group[0]
}

func normName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".local"))
}

func nameSet(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		if n = normName(n); n != "" {
			out[n] = true
		}
	}
	return out
}

// match liga cada IP a um registro do MAC: nome mostrado, qualquer nome, IP e,
// sobrando um par único, troca de IP. Quem sobra é aparelho novo.
func (p *macPlan) match(group []*proto.ScanDevice, records []*deviceRow) {
	names := make([]map[string]bool, len(group))
	for i, d := range group {
		s := signalsFrom(d)
		names[i] = nameSet(s.friendly, s.ssdpName, s.hostname, s.netbios)
	}
	for i, d := range group {
		others := map[string]bool{}
		for j := range group {
			for n := range names[j] {
				if j != i && !names[i][n] {
					others[n] = true
				}
			}
		}
		p.foreign[d.IP] = others
	}

	used := map[string]bool{}
	done := make([]bool, len(group))
	// pair liga só pares únicos dos dois lados.
	pair := func(same func(i int, r *deviceRow) bool) {
		type hit struct {
			i int
			r *deviceRow
		}
		var hits []hit
		perIP, perRec := map[int]int{}, map[string]int{}
		for i := range group {
			for _, r := range records {
				if !done[i] && !used[r.id] && same(i, r) {
					hits = append(hits, hit{i, r})
					perIP[i]++
					perRec[r.id]++
				}
			}
		}
		for _, h := range hits {
			if perIP[h.i] == 1 && perRec[h.r.id] == 1 {
				p.assign[group[h.i].IP] = h.r
				p.reserved[h.r.id] = true
				used[h.r.id], done[h.i] = true, true
			}
		}
	}
	pair(func(i int, r *deviceRow) bool { return names[i][normName(r.name)] })
	pair(func(i int, r *deviceRow) bool {
		for n := range nameSet(r.hostname, r.netbios) {
			if names[i][n] {
				return true
			}
		}
		return false
	})
	// Dois registros no mesmo IP: vale o visto por último (records já vem nessa ordem).
	for i, d := range group {
		if done[i] {
			continue
		}
		for _, r := range records {
			if !used[r.id] && r.ip == d.IP {
				p.assign[d.IP] = r
				p.reserved[r.id] = true
				used[r.id], done[i] = true, true
				break
			}
		}
	}
	// Registro ausente ou com outro nome não é reaproveitado: a máquina nova
	// herdaria a autorização e as anotações da antiga.
	pair(func(i int, r *deviceRow) bool {
		known := nameSet(r.name, r.hostname, r.netbios)
		return r.state != StateAbsent && (len(known) == 0 || len(names[i]) == 0)
	})
	for i, d := range group {
		if !done[i] {
			p.assign[d.IP] = nil
		}
	}
}

// cleanForeign tira do registro os nomes que nesta rodada são de outro IP do
// mesmo MAC. Se havia algum, os serviços e o modelo acumulados também podem ser
// da outra máquina e recomeçam desta rodada.
func (p *macPlan) cleanForeign(ip string, old *deviceRow) *deviceRow {
	f := p.foreign[ip]
	if old == nil || len(f) == 0 {
		return old
	}
	cp := *old
	mixed := false
	for _, s := range []*string{&cp.name, &cp.hostname, &cp.netbios} {
		if f[normName(*s)] {
			*s, mixed = "", true
		}
	}
	if mixed {
		cp.services, cp.model = "", ""
	}
	return &cp
}
