package inventory

import (
	"errors"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func (te *tenv) guide() *Guide {
	te.t.Helper()
	g, err := te.e.Guide(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	return g
}

func crit(g *Guide, key string) GuideCriterion {
	for _, c := range g.Criteria {
		if c.Key == key {
			return c
		}
	}
	return GuideCriterion{}
}

func states(g *Guide) map[string]string {
	out := map[string]string{}
	for _, c := range g.Criteria {
		out[c.Key] = c.State
	}
	return out
}

func strp(s string) *string { return &s }

func TestGuideEmptyNetwork(t *testing.T) {
	te := newTest(t)
	g := te.guide()
	if len(g.Steps) != 6 || len(g.Criteria) != 10 || g.OKCount != 0 || g.Badge != "" || g.Last != nil {
		t.Fatalf("vazio: %d etapas, %d critérios, ok %d, %q", len(g.Steps), len(g.Criteria), g.OKCount, g.Badge)
	}
	want := map[string]string{"dhcp": CritPending, "names": CritPending, "risks": CritPending, "internet": CritConfirm,
		"dangerous": CritPending, "probed": CritPending, "passwords": CritConfirm, "approved": CritPending, "router": CritPending, "guest": CritPending}
	for k, v := range want {
		if states(g)[k] != v {
			t.Fatalf("%s = %s, quer %s", k, states(g)[k], v)
		}
	}
	// Só a etapa 5 (Claude, opcional) fica ok.
	for _, st := range g.Steps {
		if st.OK != (st.N == 5) {
			t.Fatalf("etapa %d ok = %v", st.N, st.OK)
		}
	}
	if g.DoneSteps != 1 || g.Edge.Guest.State != "none" || g.Edge.Router != nil {
		t.Fatalf("barra %d, borda %+v", g.DoneSteps, g.Edge)
	}
	if c := crit(g, "dhcp"); c.Detail.PT != "Ainda não comparado nesta rede" || c.Detail.EN == "" || c.Action != "comparar" {
		t.Fatalf("dhcp: %+v", c)
	}
}

func TestGuideFlowSkipMarkConclude(t *testing.T) {
	te := newTest(t)
	gw := proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}}
	a, b := dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11")
	agent := dev("192.168.0.2", "00:aa:00:00:00:02") // o próprio agente: não conta
	te.scan(gw, a, b, agent)
	te.probe([]int{22, 80}, nil,
		proto.ProbeTarget{IP: "192.168.0.1", Responsive: true, TCPOpen: []int{80}},
		proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{22}},
		proto.ProbeTarget{IP: "192.168.0.11", Responsive: true})

	g := te.guide()
	if g.Steps[2].OK != true || states(g)["probed"] != CritOK {
		t.Fatalf("sondagem: etapa 3 %v, critério %s", g.Steps[2].OK, states(g)["probed"])
	}
	if g.Steps[1].OK || g.FirstPendingDeviceID == "" {
		t.Fatalf("identificar sem nomes: %+v", g.Steps[1])
	}
	if got := g.Steps[2].Live[1]; got.Color != LineOrange || got.Text.PT != "Portas para revisar: 22 ×1" {
		t.Fatalf("portas sensíveis: %+v", got)
	}
	// Nomes e responsáveis em todos (o agente não precisa).
	for _, mac := range []string{gwMAC, a.MAC, b.MAC} {
		if _, err := te.e.EditDevice(ctx, te.deviceByMAC(mac), EditInput{Name: strp("Aparelho " + mac), Owner: strp("Ana")}); err != nil {
			t.Fatal(err)
		}
	}
	// Comparar com DHCP: 3 de 3.
	if _, err := te.e.CompareDHCP(ctx, DefaultNetwork, ParseDHCPList("192.168.0.1\n192.168.0.10\n192.168.0.11\n"), "", "admin"); err != nil {
		t.Fatal(err)
	}
	g = te.guide()
	if !g.Steps[0].OK || !g.Steps[1].OK || states(g)["names"] != CritOK || states(g)["dhcp"] != CritOK || g.FirstPendingDeviceID != "" {
		t.Fatalf("depois de nomear e comparar: etapas %v %v, critérios %v", g.Steps[0].OK, g.Steps[1].OK, states(g))
	}
	if c := crit(g, "names"); c.Detail.PT != "3 aparelhos online identificados" {
		t.Fatalf("nomes: %q", c.Detail.PT)
	}

	// Pular: etapa ok não se pula; etapa 6 nunca; a 4 sim, e Retomar apaga.
	if err := te.e.SetGuideSkip(ctx, DefaultNetwork, 1, "já feito", "tec"); !errors.Is(err, ErrGuideStep) {
		t.Fatalf("pular etapa ok: %v", err)
	}
	if err := te.e.SetGuideSkip(ctx, DefaultNetwork, 6, "x", "tec"); !errors.Is(err, ErrGuideStep) {
		t.Fatalf("pular etapa 6: %v", err)
	}
	if err := te.e.SetGuideSkip(ctx, DefaultNetwork, 4, "cliente pediu para depois", "tec"); err != nil {
		t.Fatal(err)
	}
	g = te.guide()
	if g.Steps[3].Skip == nil || g.Steps[3].Skip.Reason != "cliente pediu para depois" || g.Steps[3].Skip.By != "tec" || g.DoneSteps != 5 {
		t.Fatalf("pulada: %+v, barra %d", g.Steps[3].Skip, g.DoneSteps)
	}

	// Senhas: marca vale 30 dias.
	if err := te.e.SetGuideMark(ctx, DefaultNetwork, "roteador e câmera conferidos", "tec"); err != nil {
		t.Fatal(err)
	}
	if c := crit(te.guide(), "passwords"); c.State != CritOK || c.Detail.PT == "" {
		t.Fatalf("senhas: %+v", c)
	}

	// Concluir com pendência exige motivo.
	if _, _, err := te.e.ConcludeGuide(ctx, DefaultNetwork, ConcludeInput{Username: "tec"}); !errors.Is(err, ErrGuideReason) {
		t.Fatalf("sem motivo: %v", err)
	}
	run, snap, err := te.e.ConcludeGuide(ctx, DefaultNetwork, ConcludeInput{UserID: "usr_1", Username: "tec", Client: "Casa da Ana",
		Reason: "roteador do provedor, sem acesso"})
	if err != nil {
		t.Fatal(err)
	}
	if run.Technician != "tec" || run.Client != "Casa da Ana" || run.OKCount != 4 || run.Total != 10 || run.Exceptions == "" || run.Expired {
		t.Fatalf("conclusão: %+v", run)
	}
	if snap.Steps[3].Skip == nil {
		t.Fatal("a foto deveria guardar a etapa pulada")
	}
	g = te.guide()
	if g.Steps[3].Skip != nil || g.Last == nil || g.Last.ID != run.ID || g.Badge != "ok" || g.ClientHint != "Casa da Ana" {
		t.Fatalf("depois de concluir: pulo %+v, última %+v, selo %q, cliente %q", g.Steps[3].Skip, g.Last, g.Badge, g.ClientHint)
	}

	// A foto não muda quando a rede muda.
	te.scan(gw, a, b, agent, dev("192.168.0.12", "00:aa:00:00:00:12"))
	if g := te.guide(); states(g)["names"] == CritOK {
		t.Fatal("aparelho novo sem nome deveria deixar o critério pendente")
	}
	r2, s2, err := te.e.GuideSnapshot(ctx, DefaultNetwork, 0)
	if err != nil || r2.ID != run.ID || crit(s2, "names").State != CritOK || s2.OKCount != 4 {
		t.Fatalf("foto: %+v %v %v", r2, crit(s2, "names"), err)
	}
	if _, _, err := te.e.GuideSnapshot(ctx, DefaultNetwork, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foto inexistente: %v", err)
	}

	// 30 dias depois: vencida, e a marca das senhas também.
	te.now = te.now.Add(31 * 24 * time.Hour)
	g = te.guide()
	if g.Badge != "expired" || !g.Last.Expired || states(g)["passwords"] != CritConfirm {
		t.Fatalf("31 dias: selo %q, senhas %s", g.Badge, states(g)["passwords"])
	}
	runs, err := te.e.GuideRuns(ctx, DefaultNetwork, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("histórico: %+v %v", runs, err)
	}
}

func TestGuideInternetAndGuest(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}})
	if err := te.e.SetInternetConsent(ctx, DefaultNetwork, true); err != nil {
		t.Fatal(err)
	}
	if c := crit(te.guide(), "internet"); c.State != CritConfirm || c.Detail.PT != "Sem resposta do Shodan · verifique de novo" {
		t.Fatalf("sem consulta: %+v", c)
	}
	if err := te.e.ApplyInternet(ctx, DefaultNetwork, "200.1.2.3", 200, &InternetDB{Ports: []int{8080}}, ""); err != nil {
		t.Fatal(err)
	}
	if c := crit(te.guide(), "internet"); c.State != CritPending || c.Detail.PT != "1 porta vista da internet" {
		t.Fatalf("porta aberta: %+v", c)
	}
	if err := te.e.ApplyInternet(ctx, DefaultNetwork, "200.1.2.3", 404, nil, ""); err != nil {
		t.Fatal(err)
	}
	if c := crit(te.guide(), "internet"); c.State != CritOK {
		t.Fatalf("limpo: %+v", c)
	}
	// Visitantes: "não se aplica" com motivo conta como ok.
	if err := te.e.SetGuestNA(ctx, DefaultNetwork, "sem Wi-Fi de visitantes", "admin"); err != nil {
		t.Fatal(err)
	}
	g := te.guide()
	if c := crit(g, "guest"); c.State != CritOK || c.Detail.PT != "Não se aplica: sem Wi-Fi de visitantes" || g.Edge.Guest.State != "na" {
		t.Fatalf("não se aplica: %+v %+v", c, g.Edge.Guest)
	}
}

func TestGuideStepClaude(t *testing.T) {
	te := newTest(t)
	st5 := func() GuideStep {
		for _, s := range te.guide().Steps {
			if s.N == 5 {
				return s
			}
		}
		t.Fatal("sem etapa 5")
		return GuideStep{}
	}
	s := st5()
	if !s.OK || !s.Optional || s.Live[0].Text.PT != "Análise com Claude desligada (opcional)" || s.Live[0].Color != LineGrey ||
		s.Live[1].Text.PT != "0 análises nos últimos 30 dias" || s.Live[1].Text.EN != "0 analyses in the last 30 days" {
		t.Fatalf("desligada: %+v", s)
	}
	if _, err := te.db.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ('ai.enabled', '1')`); err != nil {
		t.Fatal(err)
	}
	add := func(at time.Time, status, net string) {
		t.Helper()
		if _, err := te.db.ExecContext(ctx, `INSERT INTO vuln_analyses(network_id, device_id, analyzed_at, level, model, status, sent_hash, sent_bytes)
			VALUES (?, 'd1', ?, 'padrao', 'claude-sonnet-5-5', ?, 'h', 1)`, net, store.FormatTime(at), status); err != nil {
			t.Fatal(err)
		}
	}
	add(te.now.Add(-24*time.Hour), "ok", DefaultNetwork)
	add(te.now.Add(-40*24*time.Hour), "ok", DefaultNetwork) // fora dos 30 dias
	add(te.now.Add(-time.Hour), "failed", DefaultNetwork)   // falhou: não conta
	add(te.now.Add(-time.Hour), "ok", "outra")              // outra rede
	s = st5()
	if s.Live[0].Text.PT != "Análise com Claude ligada" || s.Live[0].Color != LineGreen || s.Live[1].Text.PT != "1 análise nos últimos 30 dias" ||
		s.Live[1].Text.EN != "1 analysis in the last 30 days" {
		t.Fatalf("ligada: %+v", s)
	}
}
