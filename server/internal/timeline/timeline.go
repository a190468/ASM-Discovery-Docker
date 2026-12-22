// Package timeline monta a linha do tempo de um aparelho a partir do histórico
// append-only, como o EventTimelineView.BuildLines do ASM v0.8.5.
//
// Flapping não é gravado: o histórico guarda todos os eventos, e o vaivém é
// agrupado aqui, na exibição, dentro do período pedido (24 h ou 7 dias):
//   - IP alternando: ≥ 2 trocas entre varreduras e nº de trocas ≥ nº de IPs distintos;
//   - porta abrindo e fechando: porta com "abriu" e "fechou" no período; linha
//     amarela quando N = max(abriu+fechou) ≥ 3;
//   - presença: ≥ 4 eventos "saiu"/"voltou" no período.
//
// Os textos são os do original em PT-BR (eventos-e-persistencia.md §3 e §6). A
// tradução EN fica com a UI, pela chave Kind de cada linha.
package timeline

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Limiares do original.
const (
	IPFlapMinChanges   = 2
	PortFlapYellowMin  = 3
	PresenceFlapMinEvt = 4
)

// Event é uma linha de device_history.
type Event struct {
	At    time.Time // observed_at
	Kind  string    // new | returned | absent | changed | mac_changed | port_opened | port_closed | approval | merged | edited | analyzed
	Field string
	Old   string
	New   string
	Ref   string // approval: quem decidiu ou a data da aprovação; merged: motivos
}

// Tipos de linha (Line.Kind) além dos tipos de evento.
const (
	LineIPFlapping       = "ip_flapping"
	LinePortFlapping     = "port_flapping"
	LinePortOpenClose    = "port_open_close"
	LinePortsOpened      = "ports_opened"
	LinePortsClosed      = "ports_closed"
	LinePresenceFlapping = "presence_flapping"
	LineIPChanged        = "ip_changed"
	LineTypeChanged      = "type_changed"
)

// Line é uma linha da linha do tempo.
type Line struct {
	At     time.Time
	Kind   string
	Yellow bool // flapping: ponto amarelo
	Text   string
	Hint   string
}

func orEmpty(s string) string {
	if s == "" {
		return "(vazio)"
	}
	return s
}

// portLabel: "tcp/80" → "80"; "udp/53" → "53/udp".
func portLabel(field string) string {
	proto, port, ok := strings.Cut(field, "/")
	if !ok {
		return field
	}
	if proto == "udp" {
		return port + "/udp"
	}
	return port
}

// Build monta as linhas de um aparelho, em ordem cronológica. events deve ser
// só o período exibido.
func Build(events []Event) []Line {
	evs := slices.Clone(events)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].At.Before(evs[j].At) })
	var lines []Line
	lines = append(lines, ipLines(evs)...)
	lines = append(lines, portLines(evs)...)
	lines = append(lines, presenceLines(evs)...)
	for _, e := range evs {
		switch {
		case e.Kind == "new":
			lines = append(lines, Line{At: e.At, Kind: e.Kind, Text: "Apareceu na rede pela primeira vez"})
		case e.Kind == "changed" && e.Field == "type":
			lines = append(lines, Line{At: e.At, Kind: LineTypeChanged,
				Text: fmt.Sprintf("Tipo detectado mudou: %s → %s", orEmpty(e.Old), orEmpty(e.New))})
		case e.Kind == "mac_changed":
			lines = append(lines, Line{At: e.At, Kind: e.Kind,
				Text: fmt.Sprintf("MAC mudou: %s → %s", orEmpty(e.Old), orEmpty(e.New))})
		case e.Kind == "approval":
			if l, ok := approvalLine(e); ok {
				lines = append(lines, l)
			}
		case e.Kind == "analyzed":
			// Analisar aparelho com Claude: New = "sim provável enviadas".
			text := "Análise de vulnerabilidade"
			var yes, likely, sent int
			if n, _ := fmt.Sscanf(e.New, "%d %d %d", &yes, &likely, &sent); n == 3 {
				text += fmt.Sprintf(": %d se aplica(m), %d provável(is), de %d CVE(s) candidata(s)", yes, likely, sent)
			}
			lines = append(lines, Line{At: e.At, Kind: e.Kind, Text: text})
		case e.Kind == "active_scan":
			// Scan ativo com Claude: New = "altas médias verificações".
			text := "Scan ativo"
			var high, medium, checks int
			if n, _ := fmt.Sscanf(e.New, "%d %d %d", &high, &medium, &checks); n == 3 {
				text += fmt.Sprintf(": %d alta(s), %d média(s), %d verificações", high, medium, checks)
			}
			lines = append(lines, Line{At: e.At, Kind: e.Kind, Text: text})
		case e.Kind == "merged" && e.Field == "merged_from":
			text := "Registros juntados"
			if slices.Contains(strings.Split(e.Ref, ","), "cards") {
				text += " (mesma máquina, mais de uma placa de rede)"
			} else if why := mergeWhyText(e.Ref); why != "" {
				text += " (MAC privado: " + why + ")"
			}
			lines = append(lines, Line{At: e.At, Kind: e.Kind, Text: text})
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].At.Before(lines[j].At) })
	return lines
}

// ipChanges junta as trocas de uma mesma varredura (mesmo horário) na mudança
// líquida dela. Várias trocas na mesma varredura são vários IPs respondendo com o
// mesmo MAC, que versões antigas gravavam como se um IP alternasse.
func ipChanges(evs []Event) []Event {
	var out []Event
	for _, e := range evs {
		if e.Kind != "changed" || e.Field != "ip" {
			continue
		}
		if n := len(out); n > 0 && out[n-1].At.Equal(e.At) {
			out[n-1].New = e.New
			continue
		}
		out = append(out, e)
	}
	return slices.DeleteFunc(out, func(e Event) bool { return e.Old == e.New })
}

func ipLines(evs []Event) []Line {
	changes := ipChanges(evs)
	distinct := []string{}
	for _, e := range changes {
		for _, ip := range []string{e.Old, e.New} {
			if ip != "" && !slices.Contains(distinct, ip) {
				distinct = append(distinct, ip)
			}
		}
	}
	if len(changes) >= IPFlapMinChanges && len(changes) >= len(distinct) {
		return []Line{{
			At: changes[len(changes)-1].At, Kind: LineIPFlapping, Yellow: true,
			Text: fmt.Sprintf("IP alternando (%d trocas): %s", len(changes), strings.Join(distinct, ", ")),
			Hint: "Pode ser outro aparelho com o mesmo nome, ou MAC privado.",
		}}
	}
	out := make([]Line, 0, len(changes))
	for _, e := range changes {
		out = append(out, Line{At: e.At, Kind: LineIPChanged,
			Text: fmt.Sprintf("IP mudou: %s → %s", orEmpty(e.Old), orEmpty(e.New))})
	}
	return out
}

func portLines(evs []Event) []Line {
	type count struct {
		opened, closed int
		last           time.Time
	}
	counts := map[string]*count{}
	var order []string
	for _, e := range evs {
		if e.Kind != "port_opened" && e.Kind != "port_closed" {
			continue
		}
		c := counts[e.Field]
		if c == nil {
			c = &count{}
			counts[e.Field] = c
			order = append(order, e.Field)
		}
		if e.Kind == "port_opened" {
			c.opened++
		} else {
			c.closed++
		}
		c.last = e.At
	}
	var out []Line
	var flap []string
	n := 0
	var flapAt time.Time
	for _, f := range order {
		c := counts[f]
		if c.opened > 0 && c.closed > 0 {
			flap = append(flap, portLabel(f))
			n = max(n, c.opened+c.closed)
			if c.last.After(flapAt) {
				flapAt = c.last
			}
		}
	}
	if len(flap) > 0 {
		ports := strings.Join(flap, ", ")
		switch {
		case n >= PortFlapYellowMin:
			out = append(out, Line{At: flapAt, Kind: LinePortFlapping, Yellow: true,
				Text: fmt.Sprintf("Porta(s) abrindo e fechando (%d×): %s", n, ports),
				Hint: "Provável ruído: sondagem instável ou IP trocando de aparelho."})
		case len(flap) == 1:
			out = append(out, Line{At: flapAt, Kind: LinePortOpenClose, Text: "Porta abriu e fechou: " + ports})
		default:
			out = append(out, Line{At: flapAt, Kind: LinePortOpenClose, Text: "Portas abriram e fecharam: " + ports})
		}
	}
	// Demais portas: agrupadas por minuto.
	type key struct {
		minute time.Time
		kind   string
	}
	groups := map[key][]string{}
	var keys []key
	for _, e := range evs {
		if (e.Kind != "port_opened" && e.Kind != "port_closed") || slices.Contains(flap, portLabel(e.Field)) {
			continue
		}
		k := key{e.At.Truncate(time.Minute), e.Kind}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		if l := portLabel(e.Field); !slices.Contains(groups[k], l) {
			groups[k] = append(groups[k], l)
		}
	}
	for _, k := range keys {
		if k.kind == "port_opened" {
			out = append(out, Line{At: k.minute, Kind: LinePortsOpened, Text: "Porta(s) aberta(s): " + strings.Join(groups[k], ", ")})
		} else {
			out = append(out, Line{At: k.minute, Kind: LinePortsClosed, Text: "Porta(s) fechada(s): " + strings.Join(groups[k], ", ")})
		}
	}
	return out
}

func presenceLines(evs []Event) []Line {
	var pres []Event
	exits := 0
	for _, e := range evs {
		switch e.Kind {
		case "absent":
			exits++
			pres = append(pres, e)
		case "returned":
			pres = append(pres, e)
		}
	}
	if len(pres) >= PresenceFlapMinEvt {
		return []Line{{
			At: pres[len(pres)-1].At, Kind: LinePresenceFlapping, Yellow: true,
			Text: fmt.Sprintf("Saiu e voltou à rede %d vezes", max(exits, 2)),
			Hint: "Sinal fraco ou economia de bateria costumam causar isso.",
		}}
	}
	out := make([]Line, 0, len(pres))
	for _, e := range pres {
		text := "Voltou à rede"
		if e.Kind == "absent" {
			text = "Saiu da rede"
		}
		out = append(out, Line{At: e.At, Kind: e.Kind, Text: text})
	}
	return out
}

// approvalLine: linhas de Aparelhos autorizados, com os textos do
// EventTimelineView do original.
func approvalLine(e Event) (Line, bool) {
	l := Line{At: e.At, Kind: "approval_" + e.New}
	switch e.New {
	case "pending":
		l.Text = "Fora da lista aprovada"
		l.Hint = "Abra Aparelhos autorizados para autorizar, mesclar ou marcar como não reconhecido."
	case "authorized":
		l.Text = "Autorizado"
		if e.Ref != "" {
			l.Text += " por " + e.Ref
		}
	case "unrecognized":
		l.Text = "Marcado como não reconhecido"
		l.Hint = "Bloqueie o MAC no roteador e troque a senha do Wi-Fi."
	case "removed":
		l.Text = "Retirado da lista aprovada"
	default:
		return l, false
	}
	return l, true
}

// MergeWhy são os textos dos motivos de uma sugestão de mesclagem (Tr do
// MergeSuggestions do original).
var MergeWhy = map[string]string{
	"mdns": "nome mDNS", "hostname": "hostname", "name": "nome detectado", "vendor": "fabricante",
	"model": "modelo", "type": "tipo", "ports": "portas", "ip": "IP",
}

func mergeWhyText(ref string) string {
	var parts []string
	for _, k := range strings.Split(ref, ",") {
		if t, ok := MergeWhy[k]; ok {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, ", ")
}
