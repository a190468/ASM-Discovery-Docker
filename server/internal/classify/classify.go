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
	// Tipos das tabelas de regras usados no refino e na estabilidade.
	TypeComputer = "Computador"
	TypeMac      = "Computador (Mac)"
	TypeApple    = "Apple (iPhone, iPad ou Mac)"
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
	// MacPorts: 5000 e 7000 (receptor AirPlay) e 137/udp (NetBIOS) abertas.
	// iPhone, iPad e Apple TV não respondem NetBIOS; um Mac responde às três.
	MacPorts bool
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
	res := Result{Type: best, Confidence: bestScore, Evidence: strings.Join(s.evidence[best], "; ")}
	return refine(res, in)
}

// refine troca um tipo genérico ("Apple (iPhone, iPad ou Mac)" ou o de MAC
// privado) pelo específico quando há prova: o modelo ou as portas de um Mac.
// Decisão nova: na v0.8.5 os serviços Apple somavam mais que o modelo, e o Mac
// ficava em "Celulares e tablets" (ARCHITECTURE.md §3.1).
func refine(r Result, in Input) Result {
	if r.Type != TypeApple && r.Type != TypePrivate {
		return r
	}
	model := strings.ToLower(in.Model)
	for _, m := range modelRules {
		if (m.typ == TypeMac || m.typ == "Celular" || m.typ == "Tablet") && strings.Contains(model, m.match) {
			return Result{Type: m.typ, Confidence: m.weight, Evidence: "modelo " + m.match}
		}
	}
	if in.MacPorts {
		return Result{Type: TypeMac, Confidence: r.Confidence, Evidence: r.Evidence + "; portas 5000, 7000 e 137/udp"}
	}
	return r
}

// Stable evita que o tipo oscile entre varreduras por causa de um sinal que nem
// sempre chega. Entre "Computador" e "Computador ou NAS", que para o técnico são
// a mesma coisa, vale o que já estava; um Mac não volta a tipo genérico.
func Stable(old, detected string) string {
	switch {
	case old == TypeComputer && detected == TypeNAS,
		old == TypeNAS && detected == TypeComputer,
		old == TypeMac && (detected == TypeApple || detected == TypePrivate):
		return old
	}
	return detected
}
