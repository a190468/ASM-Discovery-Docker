// Package priority monta a fila de prioridades: para cada par aparelho + CVE,
// uma regra fixa, sem IA, diz o que corrigir primeiro (ARCHITECTURE.md §3.3).
//
// A base é a árvore de decisão SSVC da CISA (CISA Coordinator 2.0.3), com duas
// adaptações: a importância do aparelho, respondida pelo técnico, entra no
// lugar de "missão e bem-estar"; e falha já usada em ataques fica no mínimo em
// Attend (decisão do André, 2027-01-01). A IA só participa antes, no Analisar
// aparelho, que diz quais CVEs se aplicam; ela não muda a ordem.
package priority

import (
	"cmp"
	"strings"
)

// RuleVersion muda sempre que a regra, um valor assumido ou o desempate muda.
// Vai na resposta da API para o estudo saber qual regra gerou a fila.
const RuleVersion = "1"

// Class é a urgência. Nomes da CISA aqui; a tela traduz para linguagem simples.
type Class string

// Classes, da mais urgente para a menos.
const (
	Act       Class = "act"        // Corrigir agora
	Attend    Class = "attend"     // Corrigir em breve
	TrackStar Class = "track_star" // Acompanhar de perto
	Track     Class = "track"      // Manutenção normal
)

func (c Class) rank() int {
	switch c {
	case Act:
		return 0
	case Attend:
		return 1
	case TrackStar:
		return 2
	}
	return 3
}

// Exploração conhecida.
const (
	ExploitNone   = "none"
	ExploitPoC    = "poc"
	ExploitActive = "active"
)

// Importância do aparelho (os níveis de devices.criticality e devices.leak).
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// tree[exploração][automatizável][impacto total] = classe para importância
// baixa, média e alta. Conferida em teste com a tabela publicada pelo CERT/CC
// (testdata/cisa_coordinator_2_0_3.csv).
var tree = map[string][2][2][3]Class{
	ExploitNone: {
		{{Track, Track, Track}, {Track, Track, TrackStar}},
		{{Track, Track, Attend}, {Track, Track, Attend}},
	},
	ExploitPoC: {
		{{Track, Track, TrackStar}, {Track, TrackStar, Attend}},
		{{Track, Track, Attend}, {Track, TrackStar, Attend}},
	},
	ExploitActive: {
		{{Track, Track, Attend}, {Track, Attend, Act}},
		{{Attend, Attend, Act}, {Attend, Act, Act}},
	},
}

// Decide é a classe da fila: a da árvore, com o piso Attend para falha já usada
// em ataques. O piso muda 3 das 36 linhas, todas sem ataque em massa: controle
// parcial com importância baixa ou média, e controle total com importância
// baixa. cisa é a classe da tabela publicada quando o piso subiu o item; vazia
// quando não mudou nada.
func Decide(exploitation string, automatable, totalImpact bool, importance string) (class, cisa Class) {
	c := treeClass(exploitation, automatable, totalImpact, importance)
	if exploitation == ExploitActive && c.rank() > Attend.rank() {
		return Attend, c
	}
	return c, ""
}

// treeClass aplica a árvore publicada, sem adaptação.
func treeClass(exploitation string, automatable, totalImpact bool, importance string) Class {
	return tree[exploitation][b2i(automatable)][b2i(totalImpact)][level(importance)]
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func level(importance string) int {
	switch importance {
	case High:
		return 2
	case Low:
		return 0
	}
	return 1
}

// Importance combina as duas respostas do técnico (se o aparelho parar e se os
// dados vazarem): vale a pior. Resposta que falta conta como média; assumed
// diz que ela pode mudar o resultado (com uma resposta alta, não muda mais).
func Importance(stop, leak string) (value string, assumed bool) {
	if stop == High || leak == High {
		return High, false
	}
	if stop == "" || leak == "" {
		return Medium, true
	}
	if stop == Medium || leak == Medium {
		return Medium, false
	}
	return Low, false
}

// fromVector lê do vetor CVSS (2.0 a 4.0) o que a árvore pergunta, para a CVE
// que a CISA não avaliou. ok=false se o vetor não tem as métricas.
func fromVector(vector string) (automatable, total, ok bool) {
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/") {
		if k, v, found := strings.Cut(p, ":"); found {
			m[k] = v
		}
	}
	impact := func(c, i, a, full string) bool { return m[c] == full && m[i] == full && m[a] == full }
	has := func(keys ...string) bool {
		for _, k := range keys {
			if m[k] == "" {
				return false
			}
		}
		return true
	}
	switch {
	case has("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA"): // 4.0
		return m["AV"] == "N" && m["AC"] == "L" && m["AT"] == "N" && m["PR"] == "N" && m["UI"] == "N", impact("VC", "VI", "VA", "H"), true
	case has("AV", "AC", "PR", "UI", "C", "I", "A"): // 3.0 e 3.1
		return m["AV"] == "N" && m["AC"] == "L" && m["PR"] == "N" && m["UI"] == "N", impact("C", "I", "A", "H"), true
	case has("AV", "AC", "Au", "C", "I", "A"): // 2.0
		return m["AV"] == "N" && m["AC"] == "L" && m["Au"] == "N", impact("C", "I", "A", "C"), true
	}
	return false, false, false
}

// compare ordena a fila: classe; exposto à internet; maior EPSS; maior CVSS;
// e, para a ordem ser sempre a mesma, CVE e aparelho.
func compare(a, b *Item) int {
	return cmp.Or(
		cmp.Compare(a.Class.rank(), b.Class.rank()),
		cmp.Compare(b2i(b.Exposed), b2i(a.Exposed)),
		cmp.Compare(orMinus(b.EPSS), orMinus(a.EPSS)),
		cmp.Compare(orMinus(b.CVSS), orMinus(a.CVSS)),
		cmp.Compare(a.CVE, b.CVE),
		cmp.Compare(a.DeviceID, b.DeviceID),
	)
}

func orMinus(v *float64) float64 {
	if v == nil {
		return -1
	}
	return *v
}
