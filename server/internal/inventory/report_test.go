package inventory

import (
	"strings"
	"testing"
	"time"
)

func TestGuideReportHTML(t *testing.T) {
	te := newTest(t)
	te.e.loc = time.FixedZone("BRT", -3*3600)
	run := &GuideRun{ID: 7, DoneAt: "2026-12-19T13:00:00.000Z", Username: "ana", Technician: "Ana <Técnica>", Client: "Padaria & Cia",
		OKCount: 1, Total: 2, Reason: "cliente sem senha do roteador", ValidUntil: "2027-01-18T13:00:00.000Z"}
	g := &Guide{NetworkName: "Loja", Criteria: []GuideCriterion{
		{Key: "dhcp", State: CritOK, Title: tx("Comparar com DHCP: 95% ou mais", "Compare with DHCP: 95% or more"), Detail: tx("28 de 28", "28 of 28")},
		{Key: "passwords", State: CritConfirm, Title: tx("Senhas de fábrica trocadas", "Factory passwords changed"), Detail: tx("x", "x")},
	}, Steps: []GuideStep{
		{N: 1, OK: true}, {N: 2, Skip: &GuideSkip{Reason: "sem dono"}}, {N: 3}, {N: 4}, {N: 5, OK: true}, {N: 6},
	}, Edge: GuideEdge{
		Router: &GuideEdgeRouter{Model: "TP-Link Archer C6", CheckedAt: "2026-12-19T12:00:00.000Z", UPnP: "maps", MapsCount: 2,
			Maps: []string{"TCP 37777 → Câmera"}, DNS: []string{"1.1.1.1"}, DNSState: "ok", WPSAt: "2026-12-19T12:10:00.000Z"},
		Approval: &GuideEdgeApproval{At: "2026-12-10T12:00:00.000Z", By: "ana", OutCount: 3, OutNames: []string{"TV", "Celular"}, OutUnrec: []bool{false, true}},
		Guest:    GuideEdgeGuest{State: "leaks", At: "2026-12-19T12:30:00.000Z", From: "Loja_Visitas", Subnet: "10.0.9.0/24", Tested: 5, Reachable: 2},
	}}
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	b, err := te.e.GuideReportHTML(run, g, "pt", "0.1.0", now)
	if err != nil {
		t.Fatal(err)
	}
	pt := string(b)
	for _, want := range []string{
		"Ana &lt;Técnica&gt;", "Padaria &amp; Cia", // escapado
		"Verificação concluída em 19/12/2026 10:00", "Impresso em 20/12/2026 12:00", "App 0.1.0",
		"rede NÃO aprovada · 1 de 2", "Concluída com 1 pendência: Senhas de fábrica trocadas. Motivo: cliente sem senha do roteador",
		"CONFIRMAR", "UPnP: 2 portas abertas", "TCP 37777 → Câmera", "DNS conhecido: 1.1.1.1", "WPS desligado: confirmado em", "WPA2/WPA3: não confirmado",
		"3 aparelhos fora da lista: TV, Celular (não reconhecido) e outros", "Um visitante alcança 2 de 5",
		"PULADA", "Etapas puladas · 2. Identificar: sem dono", "conic-gradient(#34c759 0 180deg",
	} {
		if !strings.Contains(pt, want) {
			t.Errorf("PT sem %q", want)
		}
	}
	b, _ = te.e.GuideReportHTML(run, g, "en-US", "0.1.0", now)
	en := string(b)
	for _, want := range []string{"Internal network check report", "network NOT approved", "Factory passwords changed", "CONFIRM", "Skipped steps · 2. Identify",
		"UPnP: 2 open ports"} {
		if !strings.Contains(en, want) {
			t.Errorf("EN sem %q", want)
		}
	}
	if ReportFileName(run, "pt") != "asm-relatorio-guia-2026-12-19.html" {
		t.Fatal(ReportFileName(run, "pt"))
	}
}
