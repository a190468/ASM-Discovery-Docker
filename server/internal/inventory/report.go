package inventory

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// Relatório A4 do Guia do técnico (GuideReport.BuildHTML da v0.8.5): HTML
// autocontido, sem script nem recurso externo, que imprime em 1 página A4.
// Diferença do original: imprime a FOTO tirada na conclusão (guide_runs),
// não o estado do momento da impressão (decisão do André, 2026-12-19).

//go:embed report.html.tmpl
var reportTmplSrc string

var reportTmpl = template.Must(template.New("report").Parse(reportTmplSrc))

// ReportLang normaliza o idioma do relatório ("en" ou "pt").
func ReportLang(s string) string {
	if strings.HasPrefix(strings.ToLower(s), "en") {
		return "en"
	}
	return "pt"
}

// ReportFileName é o nome sugerido para baixar o relatório.
func ReportFileName(run *GuideRun, lang string) string {
	day := run.DoneAt
	if len(day) >= 10 {
		day = day[:10]
	}
	if lang == "en" {
		return "asm-guide-report-" + day + ".html"
	}
	return "asm-relatorio-guia-" + day + ".html"
}

type reportCard struct {
	Class, Label, Title, Detail string
}

type reportStep struct {
	Class, Label, Name string
}

type reportEdge struct {
	Model              string
	UpColor, UpText    string
	DNSColor, DNSShort string
	Line               string
	Checked            bool
}

type reportView struct {
	Lang, Title, Net, Technician, Client string
	Done, Printed, Version               string
	OK, Total, Deg                       int
	AllOK                                bool
	Verdict, DoneText                    string
	Cards                                []reportCard
	Edge                                 reportEdge
	Approval, Guest                      string
	Steps                                []reportStep
	Skips                                string
	L                                    map[string]string
}

var reportLabels = map[string]map[string]string{
	"pt": {
		"kicker": "ASM - DISCOVERY · GUIA DO TÉCNICO", "h1": "Relatório de verificação da rede interna",
		"done": "Verificação concluída em ", "printed": "Impresso em ", "app": "App ",
		"net": "Rede", "tech": "Técnico", "client": "Cliente / local", "crit": "critérios",
		"criteria": "Critérios", "edge": "Borda da rede", "steps": "Etapas",
		"internet": "Internet", "router": "Roteador", "home": "Rede da casa",
		"noRouter": "Roteador ainda não verificado.", "approval": "Novos desde a aprovação.", "guest": "Rede de visitantes.",
		"signTech": "Técnico responsável", "signClient": "Ciente do cliente",
		"foot": "Limites: o agente vê só as sub-redes em que está ligado e não testa senhas. O roteador é lido sem senha (UPnP e o DNS que o agente usa); WPS e WPA são confirmados à mão. O teste da rede de visitantes usa ping e as portas já vistas abertas, não anúncios mDNS/SSDP. O app não tenta senhas nem explora falhas. Este relatório mostra a rede como estava na conclusão da verificação.",
	},
	"en": {
		"kicker": "ASM - DISCOVERY · TECHNICIAN GUIDE", "h1": "Internal network check report",
		"done": "Check concluded on ", "printed": "Printed on ", "app": "App ",
		"net": "Network", "tech": "Technician", "client": "Client / site", "crit": "criteria",
		"criteria": "Criteria", "edge": "Network edge", "steps": "Steps",
		"internet": "Internet", "router": "Router", "home": "Home network",
		"noRouter": "Router not checked yet.", "approval": "New since approval.", "guest": "Guest network.",
		"signTech": "Responsible technician", "signClient": "Client acknowledgement",
		"foot": "Limits: the agent only sees the subnets it is connected to and does not test passwords. The router is read without a password (UPnP and the DNS the agent uses); WPS and WPA are confirmed by hand. The guest network test uses ping and the ports already seen open, not mDNS/SSDP announcements. The app does not try passwords or exploit flaws. This report shows the network as it was when the check was concluded.",
	},
}

var stepShort = [6]Text{
	tx("Descobrir", "Discover"), tx("Identificar", "Identify"), tx("Portas", "Ports"),
	tx("Riscos", "Risks"), tx("Claude", "Claude"), tx("Rede OK", "Network OK"),
}

func (t Text) in(lang string) string {
	if lang == "en" {
		return t.EN
	}
	return t.PT
}

// whenIn formata uma data ISO no fuso do servidor no idioma pedido; vazio se
// a data não for válida.
func (e *Engine) whenIn(iso, lang string) string {
	return e.when(iso).in(lang)
}

// GuideReportHTML monta o relatório A4 de uma verificação concluída a partir
// da foto gravada na conclusão. now é a hora da impressão (rodapé do
// cabeçalho); version, a versão do servidor.
func (e *Engine) GuideReportHTML(run *GuideRun, g *Guide, lang, version string, now time.Time) ([]byte, error) {
	lang = ReportLang(lang)
	pick := func(pt, en string) string {
		if lang == "en" {
			return en
		}
		return pt
	}
	v := reportView{Lang: pick("pt-BR", "en"), L: reportLabels[lang], Version: version}
	v.Net = g.NetworkName
	if v.Net == "" {
		v.Net = pick("(sem nome)", "(no name)")
	}
	v.Technician = run.Technician
	if v.Technician == "" {
		v.Technician = run.Username
	}
	v.Client = run.Client
	v.Done = e.whenIn(run.DoneAt, lang)
	v.Printed = now.In(e.loc).Format(pick("02/01/2006 15:04", "Jan 2, 2006 15:04"))
	v.Title = pick("Relatório da verificação · ", "Check report · ") + v.Net + " · " + v.Done

	v.Total = len(g.Criteria)
	var pend []string
	for _, c := range g.Criteria {
		card := reportCard{Class: "ok", Label: "OK", Title: c.Title.in(lang), Detail: c.Detail.in(lang)}
		switch c.State {
		case CritOK:
			v.OK++
		case CritConfirm:
			card.Class, card.Label = "conf", pick("CONFIRMAR", "CONFIRM")
			pend = append(pend, card.Title)
		default:
			card.Class, card.Label = "pend", pick("PENDENTE", "PENDING")
			pend = append(pend, card.Title)
		}
		v.Cards = append(v.Cards, card)
	}
	if v.Total > 0 {
		v.Deg = (v.OK*360 + v.Total/2) / v.Total
	}
	v.AllOK = v.Total > 0 && v.OK == v.Total
	if v.AllOK {
		v.Verdict = fmt.Sprintf(pick("Resultado: rede aprovada · %d de %d critérios atendidos", "Result: network approved · %d of %d criteria met"), v.OK, v.Total)
	} else {
		v.Verdict = fmt.Sprintf(pick("Resultado: rede NÃO aprovada · %d de %d critérios atendidos", "Result: network NOT approved · %d of %d criteria met"), v.OK, v.Total)
	}
	v.DoneText = pick("Concluída por ", "Concluded by ") + run.Username + pick(". Válida até ", ". Valid until ") +
		e.whenIn(run.ValidUntil, lang) + "."
	// As pendências já aparecem nos cartões; aqui vão a contagem e o motivo.
	switch {
	case len(pend) == 1:
		v.DoneText += pick(" Concluída com 1 pendência: ", " Concluded with 1 pending item: ") + pend[0] + "."
	case len(pend) > 1:
		v.DoneText += fmt.Sprintf(pick(" Concluída com %d pendências (em laranja e cinza abaixo).", " Concluded with %d pending items (orange and grey below)."), len(pend))
	}
	if len(pend) > 0 && run.Reason != "" {
		v.DoneText += pick(" Motivo: ", " Reason: ") + run.Reason
	}

	v.Edge = e.reportEdge(g.Edge.Router, lang, pick)
	v.Approval = e.reportApproval(g.Edge.Approval, lang, pick)
	v.Guest = e.reportGuest(g.Edge.Guest, lang, pick)

	var skips []string
	for i, s := range g.Steps {
		if i >= 6 {
			break
		}
		name := fmt.Sprintf("%d. %s", s.N, stepShort[i].in(lang))
		st := reportStep{Class: "pend", Label: pick("PENDENTE", "PENDING"), Name: name}
		switch {
		case s.OK:
			st.Class, st.Label = "ok", "OK"
		case s.Skip != nil:
			st.Class, st.Label = "conf", pick("PULADA", "SKIPPED")
			skips = append(skips, name+": "+s.Skip.Reason)
		}
		v.Steps = append(v.Steps, st)
	}
	if len(skips) > 0 {
		v.Skips = pick("Etapas puladas · ", "Skipped steps · ") + strings.Join(skips, " · ")
	}

	var b bytes.Buffer
	if err := reportTmpl.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (e *Engine) reportEdge(r *GuideEdgeRouter, lang string, pick func(string, string) string) reportEdge {
	if r == nil {
		return reportEdge{}
	}
	out := reportEdge{Checked: true, Model: r.Model}
	if out.Model == "" {
		out.Model = pick("Roteador", "Router")
	}
	if len([]rune(out.Model)) > 28 {
		out.Model = string([]rune(out.Model)[:28])
	}
	switch r.UPnP {
	case "maps":
		out.UpColor = "#d70015"
		if r.MapsCount == 1 {
			out.UpText = pick("UPnP: 1 porta aberta", "UPnP: 1 open port")
		} else {
			out.UpText = fmt.Sprintf(pick("UPnP: %d portas abertas", "UPnP: %d open ports"), r.MapsCount)
		}
	case "on":
		out.UpColor, out.UpText = "#c46a00", pick("UPnP ligado, sem portas", "UPnP on, no ports")
	default:
		out.UpColor, out.UpText = "#1f8a3b", pick("UPnP desligado", "UPnP off")
	}
	dnsLong := pick("DNS não lido", "DNS not read")
	switch r.DNSState {
	case "unknown":
		out.DNSColor, out.DNSShort = "#d70015", pick("DNS desconhecido", "Unknown DNS")
		dnsLong = pick("DNS desconhecido: ", "Unknown DNS: ") + strings.Join(r.DNS, ", ")
	case "ok":
		out.DNSColor, out.DNSShort = "#1f8a3b", pick("DNS conhecido", "Known DNS")
		dnsLong = pick("DNS conhecido: ", "Known DNS: ") + strings.Join(r.DNS, ", ")
	default:
		out.DNSColor, out.DNSShort = "#6e6e73", dnsLong
	}
	line := pick("Verificado em ", "Checked on ") + e.whenIn(r.CheckedAt, lang) + " · " + out.UpText
	if len(r.Maps) > 0 {
		line += " (" + strings.Join(r.Maps, "; ") + ")"
	}
	line += " · " + dnsLong
	confirmed := func(iso string) string {
		if iso == "" {
			return pick("não confirmado", "not confirmed")
		}
		return pick("confirmado em ", "confirmed on ") + e.whenIn(iso, lang)
	}
	line += pick(" · WPS desligado: ", " · WPS off: ") + confirmed(r.WPSAt) + " · WPA2/WPA3: " + confirmed(r.WPAAt)
	out.Line = line
	return out
}

func (e *Engine) reportApproval(a *GuideEdgeApproval, lang string, pick func(string, string) string) string {
	if a == nil || a.At == "" {
		return ""
	}
	t := pick("Lista aprovada em ", "List approved on ") + e.whenIn(a.At, lang)
	if a.By != "" {
		t += pick(" por ", " by ") + a.By
	}
	t += ". "
	if a.OutCount == 0 {
		return t + pick("Nenhum aparelho novo desde a aprovação.", "No new device since the approval.")
	}
	names := make([]string, len(a.OutNames))
	for i, n := range a.OutNames {
		names[i] = n
		if i < len(a.OutUnrec) && a.OutUnrec[i] {
			names[i] += pick(" (não reconhecido)", " (not recognized)")
		}
	}
	if a.OutCount == 1 {
		t += pick("1 aparelho fora da lista: ", "1 device off the list: ")
	} else {
		t += fmt.Sprintf(pick("%d aparelhos fora da lista: ", "%d devices off the list: "), a.OutCount)
	}
	t += strings.Join(names, ", ")
	if a.OutCount > len(names) {
		t += pick(" e outros", " and others")
	}
	return t + "."
}

func (e *Engine) reportGuest(g GuideEdgeGuest, lang string, pick func(string, string) string) string {
	switch g.State {
	case "na":
		return pick("Não se aplica: ", "Not applicable: ") + g.NAReason
	case "leaks", "isolated", "inconclusive":
	default:
		return pick("Não testada.", "Not tested.")
	}
	from := pick("outra rede", "another network")
	if g.From != "" {
		from = `"` + g.From + `"`
	}
	t := pick("Testada em ", "Tested on ") + e.whenIn(g.At, lang) + pick(" a partir de ", " from ") + from
	if g.Subnet != "" {
		t += " (" + g.Subnet + ")"
	}
	t += ": "
	switch g.State {
	case "leaks":
		t += fmt.Sprintf(pick("não está isolada. Um visitante alcança %d de %d aparelhos da rede principal. Correção: ligar o isolamento de clientes no roteador.",
			"not isolated. A guest reaches %d of %d devices on the main network. Fix: turn on client isolation in the router."), g.Reachable, g.Tested)
	case "isolated":
		t += fmt.Sprintf(pick("isolada. Nenhum dos %d aparelhos testados respondeu.", "isolated. None of the %d tested devices answered."), g.Tested)
	default:
		t += pick("inconclusivo.", "inconclusive.")
	}
	return t
}
