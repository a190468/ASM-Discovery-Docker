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
	if v.Day != "2026-12-17" || !v.Today || v.High != 1 || v.Services != 2 || v.Points != 5 || v.Resolved != -1 ||
		v.CovNum != 2 || v.CovDen != 3 || v.Version != "0.1.0" {
		t.Fatalf("dia 1: %+v", v)
	}

	// Dia 2, versão nova: FTP resolvido, SNMP public novo (checagem que a rede nunca teve).
	te.now = te.now.Add(24 * time.Hour)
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
	if ind.Visits[0].Today || ind.Visits[0].Points != 5 {
		t.Fatalf("dia 1 mudou: %+v", ind.Visits[0])
	}
	v = ind.Visits[1]
	if v.Day != "2026-12-18" || !v.VersionChanged || v.Resolved != 1 || v.New != 1 || v.NewCheck != 1 || v.Services != 2 {
		t.Fatalf("dia 2: %+v", v)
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
	te.now = time.Date(2026, 12, 18, 1, 30, 0, 0, time.UTC) // 22:30 do dia 17 em Brasília
	if ind := te.indicators(); len(ind.Visits) != 1 || ind.Visits[0].Day != "2026-12-17" {
		t.Fatalf("dia: %+v", ind.Visits)
	}
	// Mais visitas que o máximo: só as últimas KPIMaxVisits, da mais antiga para a mais nova.
	for range 7 {
		te.now = te.now.Add(24 * time.Hour)
		te.indicators()
	}
	ind := te.indicators()
	if len(ind.Visits) != KPIMaxVisits || ind.Visits[0].Day != "2026-12-20" || ind.Visits[4].Day != "2026-12-24" {
		t.Fatalf("janela: %+v", ind.Visits)
	}
}
