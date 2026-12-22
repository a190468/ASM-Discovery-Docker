package inventory

import (
	"context"
	"database/sql"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Comparar com DHCP (DHCPWindow + MainWindow.CompareDHCP da v0.8.5): o técnico
// copia do painel do roteador a lista de aparelhos conectados agora, salva num
// .txt e o servidor cruza cada linha com os aparelhos da rede (pelo MAC; sem
// MAC, pelo IP). A cobertura (vistos online / total da lista) é o critério 1
// do Guia do técnico, com meta de 95%.

// Situações de cada linha do resultado.
const (
	DHCPMatched = "ok"       // está na lista do roteador e o app vê online
	DHCPAbsent  = "absent"   // está na lista; o app conhece, mas está ausente agora
	DHCPOnly    = "dhcp"     // está na lista; o app nunca viu ("SÓ NO DHCP")
	DHCPAppOnly = "app_only" // o app vê online; não está na lista do roteador
)

// DHCPGoal é a meta de cobertura, em porcentagem.
const DHCPGoal = 95

// DHCPMaxEntries limita a lista lida (um roteador doméstico não passa de 250).
const DHCPMaxEntries = 1024

// DHCPEntry é um aparelho da lista do roteador.
type DHCPEntry struct {
	MAC string `json:"mac,omitempty"`
	IP  string `json:"ip,omitempty"`
}

var (
	// Como NetUtil.FindMAC da v0.8.5: octetos de 1 ou 2 dígitos ("0:1a:2b:3:4:5" do arp do macOS).
	reMACColon = regexp.MustCompile(`(?i)(?:^|[^0-9a-f:-])((?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})(?:$|[^0-9a-f:-])`)
	reMACDot   = regexp.MustCompile(`(?i)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b`)
	reMACBare  = regexp.MustCompile(`(?i)(?:^|[^0-9a-f:.-])([0-9a-f]{12})(?:$|[^0-9a-f:.-])`)
	reIPv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// normMAC devolve o MAC como aa:bb:cc:dd:ee:ff, ou "" se não for um MAC de
// unicast utilizável (todo zero, broadcast).
// padMAC completa com zero os octetos de 1 dígito ("0:1a:2b:3:4:5").
func padMAC(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

func normMAC(s string) string {
	h := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(s))
	if len(h) != 12 || h == "000000000000" || h == "ffffffffffff" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// ParseDHCPList lê o texto copiado do painel do roteador. Cada linha que tem
// um MAC ou um IPv4 vira um aparelho; o resto da linha é ignorado. Linhas
// repetidas (mesmo MAC, ou mesmo IP sem MAC) contam uma vez. IPs de rede,
// broadcast, loopback e máscaras não contam.
func ParseDHCPList(text string) []DHCPEntry {
	out := []DHCPEntry{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", "\n"), "\n") {
		if len(out) >= DHCPMaxEntries {
			break
		}
		var mac string
		if m := reMACColon.FindStringSubmatch(line); m != nil {
			mac = normMAC(padMAC(m[1]))
		} else if m := reMACDot.FindString(line); m != "" {
			mac = normMAC(m)
		} else if m := reMACBare.FindStringSubmatch(line); m != nil {
			mac = normMAC(m[1])
		}
		ip := ""
		for _, cand := range reIPv4.FindAllString(line, -1) {
			if a, err := netip.ParseAddr(cand); err == nil && usableHostIP(a) {
				ip = a.String()
				break
			}
		}
		// Linha sem MAC só conta com IP privado (RFC 1918), como na v0.8.5:
		// evita contar WAN, DNS e gateway público como aparelho.
		if mac == "" && (ip == "" || !netip.MustParseAddr(ip).IsPrivate()) {
			continue
		}
		key := "ip:" + ip
		if mac != "" {
			key = "mac:" + mac
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, DHCPEntry{MAC: mac, IP: ip})
	}
	return out
}

// usableHostIP descarta o que aparece numa tabela de roteador mas não é
// aparelho: 0.0.0.0, loopback, multicast, broadcast, máscaras (255.x) e
// endereços terminados em .0 ou .255.
func usableHostIP(a netip.Addr) bool {
	if !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return false
	}
	b := a.As4()
	return b[0] != 255 && b[0] != 0 && b[3] != 0 && b[3] != 255
}

// DHCPRow é uma linha do resultado.
type DHCPRow struct {
	Status   string `json:"status"` // ok | absent | dhcp | app_only
	DeviceID string `json:"device_id,omitempty"`
	MAC      string `json:"mac,omitempty"`
	IP       string `json:"ip,omitempty"`
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"` // tipo, para mostrar quando não há nome
	Vendor   string `json:"vendor,omitempty"`
}

// DHCPCompare é o resultado gravado da última comparação da rede.
type DHCPCompare struct {
	At       string `json:"at"`
	By       string `json:"by,omitempty"`
	FileName string `json:"file_name,omitempty"`
	// Total: aparelhos na lista do roteador. Matched: desses, os vistos online.
	Total   int `json:"total"`
	Matched int `json:"matched"`
	Never   int `json:"never"`    // só no DHCP
	Absent  int `json:"absent"`   // no roteador, ausente aqui
	AppOnly int `json:"app_only"` // só o app viu
	// NoMAC: linhas da lista sem MAC (cruzadas só pelo IP; ex.: Deco mostra
	// "Não visível").
	NoMAC int `json:"no_mac,omitempty"`
	// Percent: Matched/Total arredondado; OK: Matched×100 ≥ Total×95 (regra do original).
	Percent int       `json:"percent"`
	OK      bool      `json:"ok"`
	Rows    []DHCPRow `json:"rows"`
}

func dhcpKey(net string) string { return "dhcp_last." + net }

// LastDHCPCompare devolve a última comparação da rede (nil = nunca feita).
func (e *Engine) LastDHCPCompare(ctx context.Context, networkID string) (*DHCPCompare, error) {
	var c DHCPCompare
	ok, err := e.getJSON(ctx, dhcpKey(networkID), &c)
	if err != nil || !ok {
		return nil, err
	}
	return &c, nil
}

// CompareDHCP cruza a lista do roteador com os aparelhos da rede, grava o
// resultado (é o que o Guia do técnico lê) e o devolve.
func (e *Engine) CompareDHCP(ctx context.Context, networkID string, entries []DHCPEntry, fileName, by string) (*DHCPCompare, error) {
	devs, err := e.Devices(ctx, networkID)
	if err != nil {
		return nil, err
	}
	// MACs já vistos de cada aparelho (inclusive os dos registros juntados).
	macOf := map[string][]int{}
	rows, err := e.db.QueryContext(ctx, `SELECT m.mac, COALESCE(d.merged_into, d.id) FROM device_macs m
		JOIN devices d ON d.id = m.device_id JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, d := range devs {
		idx[d.ID] = i
	}
	for rows.Next() {
		var mac, id string
		if err := rows.Scan(&mac, &id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if i, ok := idx[id]; ok {
			macOf[normMAC(mac)] = append(macOf[normMAC(mac)], i)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	// Sem MAC, cruza pelo IP. Vários registros podem ter o mesmo IP (um
	// aparelho que saiu e outro que pegou o IP dele pelo DHCP): vale o que
	// está online agora, não o registro antigo.
	online := func(d Device) bool { return d.State == StateOnline || d.State == StateNew }
	ipOf := map[string]int{}
	for i, d := range devs {
		if d.MAC != "" {
			if m := normMAC(d.MAC); !slices.Contains(macOf[m], i) {
				macOf[m] = append(macOf[m], i)
			}
		}
		if d.IP == "" {
			continue
		}
		if j, ok := ipOf[d.IP]; ok && online(devs[j]) && !online(d) {
			continue
		}
		ipOf[d.IP] = i
	}
	for i, d := range devs {
		for _, c := range d.Cards {
			if _, ok := ipOf[c.IP]; !ok && c.Present {
				ipOf[c.IP] = i
			}
		}
	}

	c := &DHCPCompare{At: e.nowStr(), By: by, FileName: fileName, Total: len(entries), Rows: []DHCPRow{}}
	used := map[int]bool{}
	for _, en := range entries {
		var i int
		var found bool
		if en.MAC != "" {
			i, found = pickByMAC(devs, macOf[en.MAC], en.IP, online)
			// Máquina virtual em bridge no Wi-Fi: o roteador conhece o MAC dela,
			// mas a rede só mostra o do computador. Vale o IP, só nesse caso.
			if j, ok := ipOf[en.IP]; !found && ok && len(devs[j].SameMAC) > 0 {
				i, found = j, true
			}
		} else {
			c.NoMAC++
			i, found = ipOf[en.IP]
		}
		if !found {
			c.Never++
			c.Rows = append(c.Rows, DHCPRow{Status: DHCPOnly, MAC: en.MAC, IP: en.IP})
			continue
		}
		d := devs[i]
		used[i] = true
		row := DHCPRow{DeviceID: d.ID, MAC: firstNonEmpty(en.MAC, d.MAC), IP: firstNonEmpty(en.IP, d.IP), Name: d.Name, Type: d.Type, Vendor: d.Vendor}
		if en.MAC == "" {
			for _, cd := range d.Cards {
				if cd.IP == en.IP && d.IP != en.IP {
					row.MAC = cd.MAC
				}
			}
		}
		if online(d) {
			row.Status = DHCPMatched
			c.Matched++
		} else {
			row.Status = DHCPAbsent
			c.Absent++
		}
		c.Rows = append(c.Rows, row)
	}
	for i, d := range devs {
		if used[i] || !online(d) {
			continue
		}
		c.AppOnly++
		c.Rows = append(c.Rows, DHCPRow{Status: DHCPAppOnly, DeviceID: d.ID, MAC: d.MAC, IP: d.IP, Name: d.Name, Type: d.Type, Vendor: d.Vendor})
	}
	c.Percent, c.OK = dhcpCoverage(c.Matched, c.Total)
	order := map[string]int{DHCPOnly: 0, DHCPAbsent: 1, DHCPAppOnly: 2, DHCPMatched: 3}
	sort.SliceStable(c.Rows, func(a, b int) bool {
		ra, rb := c.Rows[a], c.Rows[b]
		if order[ra.Status] != order[rb.Status] {
			return order[ra.Status] < order[rb.Status]
		}
		return ipLess(ra.IP, rb.IP)
	})
	if err := e.db.Tx(ctx, func(tx *sql.Tx) error { return setJSON(ctx, tx, dhcpKey(networkID), c) }); err != nil {
		return nil, err
	}
	return c, nil
}

// pickByMAC escolhe entre os aparelhos que têm o MAC: o do IP da lista, senão um
// que está online, senão o primeiro.
func pickByMAC(devs []Device, cands []int, ip string, online func(Device) bool) (int, bool) {
	if len(cands) == 0 {
		return 0, false
	}
	best := cands[0]
	for _, i := range cands {
		if ip != "" && devs[i].IP == ip {
			return i, true
		}
		if online(devs[i]) && !online(devs[best]) {
			best = i
		}
	}
	return best, true
}

// dhcpCoverage devolve a porcentagem arredondada e se bate a meta de 95%
// (vistos×100 ≥ total×95, como no original). Lista vazia não bate.
func dhcpCoverage(matched, total int) (int, bool) {
	if total <= 0 {
		return 0, false
	}
	return (matched*100 + total/2) / total, matched*100 >= total*DHCPGoal
}

// ipLess ordena IPv4 numericamente (vazios no fim).
func ipLess(a, b string) bool {
	pa, ea := netip.ParseAddr(a)
	pb, eb := netip.ParseAddr(b)
	switch {
	case ea != nil && eb != nil:
		return a < b
	case ea != nil:
		return false
	case eb != nil:
		return true
	}
	return pa.Less(pb)
}
