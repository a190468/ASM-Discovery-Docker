// Package classify porta o NetUtil.Classify do ASM v0.8.5: cada regra é um teste
// de substring que soma pontos para um tipo, e vence o tipo com maior total.
//
// As regras (rules.go) vêm de rules-v085.yaml, extraído do projeto Xojo. A ordem
// da soma é a do original: gateway, serviços, modelo, NetBIOS, nomes, fabricante,
// MAC privado.
//
// Desempate: no original o vencedor sai de um Dictionary sem ordem garantida, então
// o empate não tem regra definida. Aqui vence o primeiro tipo pontuado, na ordem
// acima (decisão nova, registrada no ARCHITECTURE.md).
package classify

import "strings"

// Tipos com regra fixa.
const (
	TypeUnknown = "Desconhecido"
	TypeRouter  = "Roteador"
	TypeNAS     = "Computador ou NAS"
	TypePrivate = "Celular ou computador (MAC privado)"
	// TypeAgentHost é o host do próprio agente ("Este Mac" no original, que rodava
	// no Mac do técnico).
	TypeAgentHost = "Host do agente"
)

type rule struct {
	match  string
	typ    string
	weight int
}

// Input são os sinais de um aparelho, já mesclados com o que se sabia antes.
type Input struct {
	IsSelf     bool
	IsGateway  bool
	Services   []string // ex. "googlecast", "upnp:MediaRenderer", "dial"
	Model      string
	NetBIOS    string
	Hostname   string
	Friendly   string // nome mDNS amigável
	SSDPName   string // friendlyName do XML UPnP
	Vendor     string // OUI (ou "<manufacturer> (UPnP)")
	SSDPMaker  string // manufacturer do XML UPnP
	PrivateMAC bool
}

// Result é o tipo vencedor, a confiança (total de pontos do vencedor, sem
// normalizar, como det_type_conf no original) e a evidência.
type Result struct {
	Type       string
	Confidence int
	Evidence   string
}

type scorer struct {
	order    []string
	score    map[string]int
	evidence map[string][]string
}

func (s *scorer) add(typ string, w int, ev string) {
	if _, ok := s.score[typ]; !ok {
		s.order = append(s.order, typ)
	}
	s.score[typ] += w
	for _, e := range s.evidence[typ] {
		if e == ev {
			return
		}
	}
	s.evidence[typ] = append(s.evidence[typ], ev)
}

func (s *scorer) apply(rules []rule, haystack, label string) {
	if strings.TrimSpace(haystack) == "" {
		return
	}
	for _, r := range rules {
		if strings.Contains(haystack, r.match) {
			s.add(r.typ, r.weight, label+" "+r.match)
		}
	}
}

// Classify devolve o tipo detectado.
func Classify(in Input) Result {
	if in.IsSelf {
		return Result{Type: TypeAgentHost, Evidence: "interface local"}
	}
	s := &scorer{score: map[string]int{}, evidence: map[string][]string{}}
	if in.IsGateway {
		s.add(TypeRouter, 10, "gateway padrão")
	}
	s.apply(serviceRules, " "+strings.ToLower(strings.Join(in.Services, " "))+" ", "serviço")
	s.apply(modelRules, strings.ToLower(in.Model), "modelo")
	if in.NetBIOS != "" {
		s.add(TypeNAS, 3, "responde NetBIOS")
	}
	s.apply(nameRules, strings.ToLower(" "+in.Hostname+" "+in.Friendly+" "+in.NetBIOS+" "+in.SSDPName), "nome")
	s.apply(vendorRules, strings.ToLower(in.Vendor+" "+in.SSDPMaker), "fabricante")
	if in.PrivateMAC {
		s.add(TypePrivate, 2, "MAC localmente administrado")
	}

	best, bestScore := "", 0
	for _, t := range s.order {
		if s.score[t] > bestScore {
			best, bestScore = t, s.score[t]
		}
	}
	if best == "" {
		return Result{Type: TypeUnknown, Evidence: "nenhuma evidência"}
	}
	return Result{Type: best, Confidence: bestScore, Evidence: strings.Join(s.evidence[best], "; ")}
}
