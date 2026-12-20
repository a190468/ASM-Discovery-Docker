package inventory

import (
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) indicators() *Indicators {
	te.t.Helper()
	return te.indicatorsLive(true)
}

func (te *tenv) indicatorsLive(live bool) *Indicators {
	te.t.Helper()
	ind, err := te.e.Indicators(ctx, DefaultNetwork, live)
	if err != nil {
		te.t.Fatal(err)
	}
	return ind
}

func TestIndicatorsVisits(t *testing.T) {
	te := newTest(t)
	te.e.loc = time.UTC
	te.e.version = "0.1.0"
	if ind := te.indicators(); !ind.Live || len(ind.Visits) != 1 || ind.Visits[0].CovDen != -1 || ind.Visits[0].Resolved != -1 {
		t.Fatalf("rede vazia: %+v", ind)
	}
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"))
	te.probe([]int{21, 23}, nil,
		proto.ProbeTarget{IP: "192.168.0.1", Responsive: true},
		proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{21, 23}})
	te.risk("res_d1", proto.RiskResult{CheckID: "d1", Tasks: []proto.RiskTaskResult{
		{IP: "192.168.0.10", Check: proto.RiskCheckTelnet, Port: 23, Reached: true, Connected: true, Banner: "login:"},
		{IP: "192.168.0.10", Check: proto.RiskCheckFTP, Port: 21, Reached: true, Connected: true, Banner: "220 ready"},
	}})
	ind := te.indicators()
	if len(ind.Visits) != 1 {
		t.Fatalf("visitas: %+v", ind.Visits)
	}
	v := ind.Visits[0]
	if v.Day != "2026-12-17" || v.WeekStart != "2026-12-14" || v.WeekEnd != "2026-12-20" || v.Days != 1 || !v.Current || v.High != 1 || v.Services != 2 || v.Points != 5 || v.Resolved != -1 ||
		v.CovNum != 2 || v.CovDen != 3 || v.Version != "0.1.0" {
		t.Fatalf("dia 1: %+v", v)
	}

	// Outro dia da mesma semana: continua uma semana só, com a foto mais nova.
	te.now = te.now.Add(24 * time.Hour)
	if ind := te.indicators(); len(ind.Visits) != 1 || ind.Visits[0].Days != 2 || ind.Visits[0].Day != "2026-12-18" {
		t.Fatalf("mesma semana: %+v", ind.Visits)
	}

	// Semana seguinte, versão nova: FTP resolvido, SNMP public novo (checagem que a rede nunca teve).
	te.now = te.now.Add(6 * 24 * time.Hour)
	te.e.version = "0.2.0"
	te.risk("res_d2", proto.RiskResult{CheckID: "d2", Tasks: []proto.RiskTaskResult{
		{IP: "192.168.0.10", Check: proto.RiskCheckTelnet, Port: 23, Reached: true, Connected: true, Banner: "login:"},
		{IP: "192.168.0.10", Check: proto.RiskCheckFTP, Port: 21, Reached: true, Connected: false},
		{IP: "192.168.0.10", Check: proto.RiskCheckSNMPPublic, Port: 161, Reached: true, SNMPReply: true, SNMPDescr: "Linux"},
	}})
	ind = te.indicators()
	if len(ind.Visits) != 2 {
		t.Fatalf("visitas: %+v", ind.Visits)
	}
	if ind.Visits[0].Current || ind.Visits[0].Points != 5 || ind.Visits[0].Resolved != -1 {
		t.Fatalf("semana 1 mudou: %+v", ind.Visits[0])
	}
	v = ind.Visits[1]
	if v.Day != "2026-12-24" || v.WeekStart != "2026-12-21" || !v.Current || !v.VersionChanged || v.Resolved != 1 || v.New != 1 || v.NewCheck != 1 || v.Services != 2 {
		t.Fatalf("semana 2: %+v", v)
	}

	// Sem agente: só leitura, nenhuma foto nova.
	te.now = te.now.Add(24 * time.Hour)
	if ind := te.indicatorsLive(false); ind.Live || len(ind.Visits) != 2 {
		t.Fatalf("sem agente: %+v", ind)
	}
}

func TestIndicatorsDayUsesLocation(t *testing.T) {
	te := newTest(t)
	te.e.loc = time.FixedZone("BRT", -3*3600)
	te.now = time.Date(2026, 12, 21, 1, 30, 0, 0, time.UTC) // domingo 20, 22:30 em Brasília
	if ind := te.indicators(); len(ind.Visits) != 1 || ind.Visits[0].Day != "2026-12-20" || ind.Visits[0].WeekStart != "2026-12-14" {
		t.Fatalf("dia: %+v", ind.Visits)
	}
	// Mais semanas que o máximo: só as últimas KPIMaxVisits, da mais antiga para a mais nova.
	for range 10 {
		te.now = te.now.Add(7 * 24 * time.Hour)
		te.indicators()
	}
	ind := te.indicators()
	if len(ind.Visits) != KPIMaxVisits || ind.Visits[0].WeekStart != "2027-01-04" || ind.Visits[KPIMaxVisits-1].WeekStart != "2027-02-22" {
		t.Fatalf("janela: %+v", ind.Visits)
	}
}

func TestKPIWeekStart(t *testing.T) {
	for day, want := range map[string]string{
		"2026-12-14": "2026-12-14", // segunda
		"2026-12-20": "2026-12-14", // domingo
		"2026-12-21": "2026-12-21",
		"2027-01-01": "2026-12-28", // sexta, semana que vira o ano
	} {
		if got := kpiWeekStart(day); got != want {
			t.Errorf("%s: %s, quero %s", day, got, want)
		}
	}
}

func TestKPIWeeks(t *testing.T) {
	d := func(day, ver string, points, res, nw, nc, cov int) KPIVisit {
		return KPIVisit{Day: day, At: day + "T12:00:00Z", Version: ver, Points: points, Resolved: res, New: nw, NewCheck: nc, CovNum: cov, CovDen: 10}
	}
	weeks := kpiWeeks([]KPIVisit{
		d("2026-12-03", "0.1", 9, -1, -1, 0, 5), // primeira foto da rede
		d("2026-12-04", "0.1", 8, 1, 0, 0, 6),
		// semana de 07/12 sem foto (agente desligado): não aparece
		d("2026-12-14", "0.1", 7, 2, 1, 0, 7),
		d("2026-12-16", "0.2", 9, 0, 3, 2, 8), // versão nova no meio da semana
		d("2026-12-20", "0.2", 6, 3, 0, 0, 9),
		d("2026-12-21", "0.2", 6, 0, 0, 0, 9),
	}, "2026-12-21")
	if len(weeks) != 3 {
		t.Fatalf("semanas: %+v", weeks)
	}
	w0, w1, w2 := weeks[0], weeks[1], weeks[2]
	if w0.WeekStart != "2026-11-30" || w0.Days != 2 || w0.Points != 8 || w0.Resolved != -1 || w0.New != -1 || w0.VersionChanged || w0.Current {
		t.Fatalf("semana 1 (primeira foto): %+v", w0)
	}
	if w1.WeekStart != "2026-12-14" || w1.WeekEnd != "2026-12-20" || w1.Day != "2026-12-20" || w1.Days != 3 || w1.Points != 6 ||
		w1.CovNum != 9 || w1.Resolved != 5 || w1.New != 4 || w1.NewCheck != 2 || !w1.VersionChanged || w1.Version != "0.2" || w1.Current {
		t.Fatalf("semana 2: %+v", w1)
	}
	if w2.WeekStart != "2026-12-21" || w2.Days != 1 || !w2.Current || w2.VersionChanged || w2.Resolved != 0 || w2.New != 0 {
		t.Fatalf("semana 3 (em andamento): %+v", w2)
	}
}
