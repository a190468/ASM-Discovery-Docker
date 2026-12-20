package ai

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Textos que vão para o Claude na análise de um aparelho. Os textos são os
// do original (ClaudeAnalysis.SystemPrompt, AnalysisWindow.BuildDossier e
// BuildUserText) em PT e EN (Lang.xojo_code da v0.8.5).

// Dossier é o que descreve o produto. Ficam de fora MAC, IP, nome do
// aparelho, hostname, nome da rede e os campos que o técnico preencheu.
type Dossier struct {
	Type         string
	Vendor       string
	Model        string
	SSDPServer   string
	Services     []string
	PortsChecked bool
	OpenTCP      []int
	OpenUDP      []int
	PrivateMAC   bool
	// TCPTested: quantas portas TCP a sondagem testa (lista do Apêndice A).
	TCPTested int
}

func pick(lang, pt, en string) string {
	if lang == "en" {
		return en
	}
	return pt
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}

// Lines são as linhas do dossiê (BuildDossier).
func (d Dossier) Lines(lang string) []string {
	or := func(v, pt, en string) string {
		if v == "" {
			return pick(lang, pt, en)
		}
		return v
	}
	l := []string{
		pick(lang, "Tipo detectado: ", "Detected type: ") + or(d.Type, "desconhecido", "unknown"),
		pick(lang, "Fabricante (pelo prefixo do MAC ou anúncios na rede): ", "Vendor (from the MAC prefix or network announcements): ") +
			or(d.Vendor, "desconhecido", "unknown"),
		pick(lang, "Modelo anunciado: ", "Announced model: ") + or(d.Model, "não informado", "not reported"),
		pick(lang, "Servidor anunciado via UPnP/SSDP: ", "Server announced via UPnP/SSDP: ") + or(d.SSDPServer, "nenhum", "none"),
		pick(lang, "Serviços anunciados na rede: ", "Services announced on the network: ") + or(strings.Join(d.Services, ", "), "nenhum", "none"),
	}
	if !d.PortsChecked {
		l = append(l, pick(lang, "Portas TCP abertas: ainda não sondado", "Open TCP ports: not probed yet"))
	} else {
		l = append(l,
			pick(lang, "Portas TCP abertas: ", "Open TCP ports: ")+or(joinPorts(d.OpenTCP), "nenhuma", "none")+
				" ("+strconv.Itoa(d.TCPTested)+pick(lang, " portas comuns em casa testadas)", " common home ports tested)"),
			pick(lang, "Portas UDP que responderam (UDP só conta quando o serviço responde; silêncio não prova que está fechada): ",
				"UDP ports that responded (UDP only counts when the service answers; silence does not prove it is closed): ")+
				or(joinPorts(d.OpenUDP), "nenhuma", "none")+
				pick(lang, " (testadas: 53 DNS, 123 NTP, 137 NetBIOS, 161 SNMP, 1900 SSDP/UPnP, 3702 WS-Discovery, 5060 SIP, 5351 NAT-PMP, 5353 mDNS, 5683 CoAP)",
					" (tested: 53 DNS, 123 NTP, 137 NetBIOS, 161 SNMP, 1900 SSDP/UPnP, 3702 WS-Discovery, 5060 SIP, 5351 NAT-PMP, 5353 mDNS, 5683 CoAP)"))
	}
	l = append(l, pick(lang, "Versão do firmware: desconhecida (o app não lê a versão)", "Firmware version: unknown (the app does not read the version)"))
	mac := pick(lang, "não", "no")
	if d.PrivateMAC {
		mac = pick(lang, "sim (típico de celular ou computador)", "yes (typical of a phone or computer)")
	}
	return append(l, pick(lang, "Usa MAC privado/aleatório: ", "Uses private/random MAC: ")+mac)
}

var vendorStop = map[string]bool{"inc": true, "ltd": true, "co": true, "corp": true, "corporation": true, "company": true,
	"technologies": true, "technology": true, "tech": true, "electronics": true, "communication": true, "communications": true,
	"limited": true, "gmbh": true, "llc": true, "sa": true, "s": true, "a": true, "international": true, "digital": true,
	"network": true, "networks": true, "systems": true, "industrial": true, "intelligent": true, "shenzhen": true,
	"guangzhou": true, "hangzhou": true, "beijing": true}

// VendorWord: "TP-LINK TECHNOLOGIES CO.,LTD." → "tp-link"; "Apple, Inc." → "apple".
func VendorWord(vendor string) string {
	v := strings.ToLower(strings.TrimSpace(vendor))
	// "Fabricante (UPnP)": a marca de origem não faz parte do nome.
	v = strings.TrimSuffix(v, " (upnp)")
	for _, junk := range []string{",", ".", "(", ")"} {
		v = strings.ReplaceAll(v, junk, " ")
	}
	var words []string
	for _, w := range strings.Split(v, " ") {
		if w == "" || vendorStop[w] {
			continue
		}
		words = append(words, w)
		if len(words) == 2 {
			break
		}
	}
	if len(words) == 0 {
		return ""
	}
	// Uma palavra costuma bastar (tp-link, hikvision); duas se a primeira for curta demais.
	if len(words[0]) <= 3 && len(words) > 1 {
		return words[0] + " " + words[1]
	}
	return words[0]
}

var productSkip = map[string]bool{"upnp": true, "dlnadoc": true, "linux": true, "http": true, "windows": true, "darwin": true,
	"posix": true, "unix": true, "ipos": true, "sdlna": true, "os": true}

// ProductTokens tira do cabeçalho SERVER do SSDP ("Linux/3.14 UPnP/1.0
// MiniUPnPd/2.1") até 2 produtos com versão úteis para a busca.
func ProductTokens(server string) []string {
	var out []string
	for _, tok := range strings.Split(strings.ReplaceAll(server, ",", " "), " ") {
		t := strings.TrimSpace(tok)
		if strings.Index(t, "/") <= 0 {
			continue
		}
		name, ver, _ := strings.Cut(t, "/")
		name = strings.ToLower(name)
		ver, _, _ = strings.Cut(ver, "/")
		if productSkip[name] || len([]rune(name)) < 3 {
			continue
		}
		if ver != "" {
			name += " " + ver
		}
		out = append(out, name)
		if len(out) == 2 {
			break
		}
	}
	return out
}

// Queries monta as buscas no NVD: fabricante + modelo e o software do
// cabeçalho SERVER. Até 4, com 3 caracteres ou mais, sem repetir.
func (d Dossier) Queries() []string {
	var qs []string
	add := func(q string) {
		q = strings.TrimSpace(q)
		if len([]rune(q)) < 3 || len(qs) >= 4 {
			return
		}
		for _, x := range qs {
			if x == q {
				return
			}
		}
		qs = append(qs, q)
	}
	if d.Model != "" {
		q := strings.ToLower(strings.TrimSpace(d.Model))
		if vw := VendorWord(d.Vendor); vw != "" && !strings.Contains(q, vw) {
			q = vw + " " + q
		}
		add(q)
	}
	for _, t := range ProductTokens(d.SSDPServer) {
		add(t)
	}
	return qs
}

// UserText é a mensagem do nível: o aparelho e as N CVEs mais graves.
// cands já vem ordenada da mais grave para a menos grave.
func UserText(l Level, lang string, dossier []string, cands []Candidate) string {
	var cl []string
	for _, c := range cands {
		if len(cl) >= l.MaxCVEs {
			break
		}
		d := c.Desc
		if r := []rune(d); len(r) > l.DescLen {
			d = string(r[:l.DescLen]) + "..."
		}
		score := "?"
		if c.Score >= 0 {
			score = strconv.FormatFloat(c.Score, 'f', 1, 64)
		}
		sev := c.Severity
		if sev == "" {
			sev = "?"
		}
		cl = append(cl, c.ID+" | CVSS "+score+" | "+sev+pick(lang, " | publicada ", " | published ")+c.Published+" | "+d)
	}
	u := []string{pick(lang, "Aparelho (o que um app de inventário observou na rede de casa):", "Device (what an inventory app observed on the home network):")}
	for _, l := range dossier {
		u = append(u, "- "+l)
	}
	u = append(u, "")
	if len(cl) == 0 {
		u = append(u, pick(lang,
			"Nenhuma CVE candidata foi encontrada no NVD para este aparelho. Deixe findings vazio e dê só recomendações gerais a partir das portas e serviços observados.",
			"No candidate CVE was found in the NVD for this device. Leave findings empty and give only general recommendations based on the ports and services observed."))
	} else {
		qtd := strconv.Itoa(len(cl))
		if len(cands) > len(cl) {
			qtd = pick(lang, "as ", "the ") + qtd + pick(lang, " mais graves de ", " most severe of ") + strconv.Itoa(len(cands))
		}
		u = append(u, pick(lang, "CVEs candidatas do NVD (", "Candidate CVEs from the NVD (")+qtd+
			pick(lang, "), da mais grave para a menos grave. Formato: ID | nota CVSS | gravidade | data de publicação | descrição em inglês:",
				"), from most to least severe. Format: ID | CVSS score | severity | publication date | description in English:"))
		u = append(u, cl...)
	}
	return strings.Join(u, "\n")
}

// SystemPrompt são as instruções fixas da análise.
func SystemPrompt(lang string) string {
	if lang == "en" {
		return `You help a technician who is not a security specialist (knows what IP, port, firmware and router panel are, but does not follow CVEs or attack techniques) understand the risks of a device on a home network. You receive (1) what an inventory app observed on the device, without personal identifiers, and (2) a list of candidate CVEs, taken from the NVD by keyword search (vendor, model, announced software). The search is broad: many candidates do not apply.

Task: for each candidate CVE, judge whether it applies to THIS device: "sim" when product and version match what was observed; "provavel" when the product matches but the firmware version is unknown or falls within the affected range; "improvavel" when it is another product, another model line, or a component the device does not show it has. Include in findings only the CVEs you judged sim or provavel, and at most 5 improvavel ones that look relevant at first sight but are not (so the technician understands why not). Use exactly the IDs from the list received; never cite a CVE that is not on the list. Do not invent versions, dates or details that are not in the data.

Write in English, plain and short; common technical terms are fine, security jargon needs explaining. reason: one or two sentences on why it applies or not, citing the observed data. plain_explanation: the real risk, that is, what an attacker can do and under what condition (from inside the network or from the internet, with or without a password). recommendation: one concrete action the technician can take (update firmware through the vendor's app, turn off remote access, change the default password, isolate on the guest network, replace an unsupported device). summary: two to four sentences with the overall conclusion for this device. general_recommendations: up to 4 general actions, based on the open ports and services observed, even if no CVE applies (for example, Telnet open). not_verified: what you could not confirm and the technician can check (for example, the firmware version in the device panel).`
	}
	return `Você ajuda um técnico que não é de segurança (sabe o que são IP, porta, firmware e painel de roteador, mas não acompanha CVEs nem técnicas de ataque) a entender riscos de um aparelho da rede de casa. Você recebe (1) o que um app de inventário observou no aparelho, sem identificadores pessoais, e (2) uma lista de CVEs candidatas, tirada do NVD por busca de palavras-chave (fabricante, modelo, software anunciado). A busca é ampla: muitas candidatas não se aplicam.

Tarefa: para cada CVE candidata, julgue se ela se aplica a ESTE aparelho: "sim" quando produto e versão batem com o observado; "provavel" quando o produto bate mas a versão do firmware é desconhecida ou fica dentro da faixa afetada; "improvavel" quando é outro produto, outra linha de modelos, ou um componente que o aparelho não mostra ter. Inclua em findings só as CVEs que você julgou sim ou provavel, e no máximo 5 improvaveis que pareçam relevantes à primeira vista mas não sejam (para o técnico entender por que não). Use exatamente os IDs da lista recebida; nunca cite CVE que não esteja na lista. Não invente versões, datas ou detalhes que não estejam nos dados.

Escreva em português do Brasil, direto e curto; termos técnicos comuns podem ser usados, jargão de segurança precisa de explicação. reason: uma ou duas frases sobre por que se aplica ou não, citando o dado observado. plain_explanation: o risco real, isto é, o que um atacante consegue fazer e em que condição (de dentro da rede ou pela internet, com ou sem senha). recommendation: uma ação concreta que o técnico consegue fazer (atualizar firmware pelo app do fabricante, desligar acesso remoto, trocar senha padrão, isolar na rede de convidados, substituir aparelho sem suporte). summary: duas a quatro frases com a conclusão geral para este aparelho. general_recommendations: até 4 ações gerais, a partir das portas abertas e serviços observados, mesmo que nenhuma CVE se aplique (por exemplo, Telnet aberto). not_verified: o que você não conseguiu confirmar e que o técnico pode verificar (por exemplo, a versão do firmware no painel do aparelho).`
}

// SchemaText é o formato obrigatório da resposta (JSON Schema do original).
const SchemaText = `{"type": "object", "properties": {"summary": {"type": "string"}, "findings": {"type": "array", "items": {"type": "object", "properties": {"cve_id": {"type": "string"}, "applies": {"type": "string", "enum": ["sim", "provavel", "improvavel"]}, "reason": {"type": "string"}, "plain_explanation": {"type": "string"}, "recommendation": {"type": "string"}}, "required": ["cve_id", "applies", "reason", "plain_explanation", "recommendation"], "additionalProperties": false}}, "general_recommendations": {"type": "array", "items": {"type": "string"}}, "not_verified": {"type": "array", "items": {"type": "string"}}}, "required": ["summary", "findings", "general_recommendations", "not_verified"], "additionalProperties": false}`

// FixedBytes é o tamanho das instruções fixas e do esquema, para a
// estimativa de custo.
func FixedBytes(lang string) int { return len(SystemPrompt(lang)) + len(SchemaText) }

var (
	reMAC       = regexp.MustCompile(`\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\b`)
	rePrivateIP = regexp.MustCompile(`\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254)\.\d{1,3}\.\d{1,3}\b`)
	reCVE       = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// KnownNotIn filtra os identificadores do aparelho (IP, MAC, nomes) para o
// aviso: só os de 4 caracteres ou mais que o texto montado pelo app não
// contém (ex.: "câmera" no tipo não é o nome do aparelho).
func KnownNotIn(known []string, appText string) []string {
	low := strings.ToLower(appText)
	var out []string
	for _, k := range known {
		t := strings.TrimSpace(k)
		if len([]rune(t)) < 4 || strings.Contains(low, strings.ToLower(t)) {
			continue
		}
		out = append(out, t)
	}
	return out
}

// PrivateDataWarning procura no texto o que não deveria sair da rede: os
// identificadores do aparelho e qualquer coisa com cara de MAC ou de IP
// privado. "" = não achou nada. Não bloqueia o envio.
func PrivateDataWarning(txt string, known []string, lang string) string {
	low := strings.ToLower(txt)
	for _, k := range known {
		t := strings.TrimSpace(k)
		if len([]rune(t)) < 4 {
			continue
		}
		if strings.Contains(low, strings.ToLower(t)) {
			return fmt.Sprintf(pick(lang, `Encontrei "%s" no texto, que identifica o aparelho na sua rede.`,
				`I found "%s" in the text, which identifies the device on your network.`), t)
		}
	}
	if m := reMAC.FindString(txt); m != "" {
		return pick(lang, "Encontrei algo que parece um MAC (", "I found something that looks like a MAC (") + m + pick(lang, ") no texto.", ") in the text.")
	}
	if m := rePrivateIP.FindString(txt); m != "" {
		return pick(lang, "Encontrei algo que parece um IP da rede local (", "I found something that looks like a local network IP (") + m +
			pick(lang, ") no texto.", ") in the text.")
	}
	return ""
}

// CVEsIn devolve os IDs de CVE do texto, sem repetir.
func CVEsIn(txt string) map[string]bool {
	out := map[string]bool{}
	for _, m := range reCVE.FindAllString(strings.ToUpper(txt), -1) {
		out[m] = true
	}
	return out
}
