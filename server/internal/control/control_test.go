package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

type sent struct {
	agent, typ string
	payload    any
}

type fakeHub struct {
	mu        sync.Mutex
	connected []string
	sent      []sent
	ch        chan sent
}

func (f *fakeHub) Send(_ context.Context, agentID, typ string, payload any) (string, error) {
	f.mu.Lock()
	s := sent{agentID, typ, payload}
	f.sent = append(f.sent, s)
	f.mu.Unlock()
	if f.ch != nil {
		f.ch <- s
	}
	return "cmd_1", nil
}

func (f *fakeHub) List() []agents.AgentInfo {
	var out []agents.AgentInfo
	for _, id := range f.connected {
		out = append(out, agents.AgentInfo{ID: id, Connected: true})
	}
	return out
}

func setup(t *testing.T) (*Control, *inventory.Engine, *Broker) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := inventory.New(db, inventory.Options{Logger: log})
	b := NewBroker()
	return New(e, b, log), e, b
}

func TestRunScanWithoutConnectedAgent(t *testing.T) {
	c, _, _ := setup(t)
	if _, err := c.RunScan(context.Background(), "net_default"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem hub: %v", err)
	}
	c.SetHub(&fakeHub{})
	if _, err := c.RunScan(context.Background(), "net_default"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem agente conectado: %v", err)
	}
}

// "Varrer agora": RUN_SCAN sem sub-redes (o agente escolhe); o resultado avisa a UI
// e dispara PROBE_PORTS para os aparelhos online sem sondagem recente.
func TestRunScanThenProbe(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}, ch: make(chan sent, 4)}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()
	other := b.Subscribe([]string{"net_outra"})
	defer other.Close()

	reqs, err := c.RunScan(ctx, "net_default")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || len(reqs[0].CIDRs) != 0 {
		t.Fatalf("pedidos = %+v", reqs)
	}
	if s := <-hub.ch; s.typ != proto.TypeRunScan {
		t.Fatalf("enviado %s", s.typ)
	}
	if ev := <-sub.C; ev.Type != EventScanStarted {
		t.Fatalf("evento = %+v", ev)
	}

	sr := proto.ScanResult{ScanID: reqs[0].ScanID, Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
		AgentIP: "192.168.9.2", GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
		Devices: []proto.ScanDevice{{IP: "192.168.9.1", MAC: "00:11:22:33:44:55", IsGateway: true, Sources: []string{proto.SourceARPSweep}},
			{IP: "192.168.9.5", MAC: "00:11:22:33:44:66", Sources: []string{proto.SourceARPSweep}}}}}}
	data, _ := json.Marshal(sr)
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan,
		ObservedAt: time.Now().UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	if ev := <-sub.C; ev.Type != EventScanFinished || ev.ScanID != reqs[0].ScanID {
		t.Fatalf("evento = %+v", ev)
	}
	select {
	case s := <-hub.ch:
		pp, ok := s.payload.(proto.ProbePorts)
		if s.typ != proto.TypeProbePorts || !ok || len(pp.Targets) != 2 {
			t.Fatalf("sondagem = %+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PROBE_PORTS não foi enviado depois da varredura")
	}
	select {
	case ev := <-other.C:
		t.Fatalf("evento vazou para outra rede: %+v", ev)
	default:
	}

	// 2ª vez: também sem sub-redes. Mandar as já varridas faria o agente recusar
	// tudo depois de o computador mudar de rede.
	reqs, err = c.RunScan(ctx, "net_default")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs[0].CIDRs) != 0 {
		t.Fatalf("CIDRs = %v, quer vazio", reqs[0].CIDRs)
	}
	if s := <-hub.ch; s.typ != proto.TypeRunScan || len(s.payload.(proto.RunScan).CIDRs) != 0 {
		t.Fatalf("enviado = %+v", s)
	}
}

// Varredura automática do scheduler do agente (não pedida pela UI) também
// dispara a sondagem; rodada antiga vinda do buffer não.
func TestScheduledScanProbesOnlyWhenFresh(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}, ch: make(chan sent, 4)}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()
	ingest := func(id string, at time.Time, ip, mac string) {
		t.Helper()
		sr := proto.ScanResult{ScanID: "scan_auto_" + id, Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
			AgentIP: "192.168.9.2", GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
			Devices: []proto.ScanDevice{{IP: ip, MAC: mac, Sources: []string{proto.SourceARPSweep}}}}}}
		data, _ := json.Marshal(sr)
		if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: id, Kind: proto.KindScan,
			ObservedAt: at.UnixMilli(), Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	ingest("res_old", time.Now().Add(-2*time.Hour), "192.168.9.7", "00:11:22:33:44:77")
	select {
	case s := <-hub.ch:
		t.Fatalf("rodada antiga disparou %s", s.typ)
	case <-time.After(200 * time.Millisecond):
	}
	ingest("res_new", time.Now(), "192.168.9.8", "00:11:22:33:44:88")
	select {
	case s := <-hub.ch:
		if s.typ != proto.TypeProbePorts {
			t.Fatalf("enviado %s", s.typ)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("varredura automática não disparou a sondagem")
	}
}

// Mudança de atividade do agente vira agent_status para a UI.
func TestAgentActivityPublishesStatus(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()
	c.AgentActivity(ctx, devseed.AgentID)
	select {
	case ev := <-sub.C:
		if ev.Type != EventAgentStatus || ev.AgentID != devseed.AgentID {
			t.Fatalf("evento = %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("sem agent_status")
	}
}

// Desligar a repetição reenvia a POLICY com a pausa ao agente conectado da rede.
func TestSetAutoScanResendsPolicy(t *testing.T) {
	ctx := context.Background()
	c, e, _ := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}, ch: make(chan sent, 4)}
	c.SetHub(hub)
	c.SetBasePolicy(proto.Policy{MaxConcurrentConns: 3})
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	if p := c.AgentPolicy(ctx, devseed.AgentID, proto.Policy{}); p.AutoScanPaused {
		t.Fatal("pausado por padrão")
	}
	if err := c.SetAutoScan(ctx, "net_default", false); err != nil {
		t.Fatal(err)
	}
	s := <-hub.ch
	p, ok := s.payload.(proto.Policy)
	if s.typ != proto.TypePolicy || !ok || !p.AutoScanPaused || p.MaxConcurrentConns != 3 {
		t.Fatalf("enviado %s %+v", s.typ, s.payload)
	}
	if err := c.SetAutoScan(ctx, "net_default", true); err != nil {
		t.Fatal(err)
	}
	if s := <-hub.ch; s.payload.(proto.Policy).AutoScanPaused {
		t.Fatal("religar não tirou a pausa")
	}
}

// Mudar o intervalo da varredura reenvia a POLICY com o novo intervalo,
// mantendo a pausa da rede; a reconexão (AgentPolicy) também leva o intervalo.
func TestSetScanIntervalResendsPolicy(t *testing.T) {
	ctx := context.Background()
	c, e, _ := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}, ch: make(chan sent, 4)}
	c.SetHub(hub)
	c.SetBasePolicy(proto.Policy{ScanIntervalSeconds: 600})
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	if err := c.SetAutoScan(ctx, "net_default", false); err != nil {
		t.Fatal(err)
	}
	<-hub.ch
	c.SetScanInterval(ctx, 1800)
	s := <-hub.ch
	p, ok := s.payload.(proto.Policy)
	if s.typ != proto.TypePolicy || !ok || p.ScanIntervalSeconds != 1800 || !p.AutoScanPaused {
		t.Fatalf("enviado %s %+v", s.typ, s.payload)
	}
	if p := c.AgentPolicy(ctx, devseed.AgentID, proto.Policy{ScanIntervalSeconds: 600}); p.ScanIntervalSeconds != 1800 {
		t.Fatalf("reconexão levou %d s", p.ScanIntervalSeconds)
	}
}

// "Verificar" do roteador: ROUTER_CHECK pelo agente que cobre o roteador, e o
// resultado avisa a UI.
func TestCheckRouter(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	if _, err := c.CheckRouter(ctx, "net_default", "", false); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem hub: %v", err)
	}
	hub := &fakeHub{connected: []string{devseed.AgentID}}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CheckRouter(ctx, "net_default", "", false); !errors.Is(err, ErrNoRouter) {
		t.Fatalf("sem varredura: %v", err)
	}
	sr := proto.ScanResult{ScanID: "s1", Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
		AgentIP: "192.168.9.2", GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
		Devices: []proto.ScanDevice{{IP: "192.168.9.1", MAC: "00:11:22:33:44:55", IsGateway: true, Sources: []string{proto.SourceARPSweep}}}}}}
	data, _ := json.Marshal(sr)
	old := time.Now().Add(-time.Hour).UnixMilli() // velha: não dispara sondagem
	if _, err := e.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan, ObservedAt: old, Data: data}); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()
	reqs, err := c.CheckRouter(ctx, "net_default", "", true)
	if err != nil || len(reqs) != 1 || reqs[0].GatewayIP != "192.168.9.1" || !reqs[0].PublicIP {
		t.Fatalf("%v %+v", err, reqs)
	}
	hub.mu.Lock()
	s := hub.sent[len(hub.sent)-1]
	hub.mu.Unlock()
	rc, ok := s.payload.(proto.RouterCheck)
	if s.typ != proto.TypeRouterCheck || !ok || rc.GatewayIP != "192.168.9.1" || !rc.PublicIP || rc.CheckID != reqs[0].CheckID {
		t.Fatalf("enviado %+v", s)
	}
	if ev := <-sub.C; ev.Type != EventRouterStarted || ev.RouterID != reqs[0].RouterID {
		t.Fatalf("evento = %+v", ev)
	}
	rr, _ := json.Marshal(proto.RouterResult{CheckID: rc.CheckID, GatewayIP: "192.168.9.1", UPnP: proto.UPnPNo})
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_r", Kind: proto.KindRouter,
		ObservedAt: time.Now().UnixMilli(), Data: rr}); err != nil {
		t.Fatal(err)
	}
	if ev := <-sub.C; ev.Type != EventRouterFinished || ev.CheckID != rc.CheckID {
		t.Fatalf("evento = %+v", ev)
	}
	if _, err := c.CheckRouter(ctx, "net_default", "rtr_de_outra_rede", false); !errors.Is(err, ErrNoRouter) {
		t.Fatalf("roteador desconhecido: %v", err)
	}
}

// "Sondar portas" da tela: todos os online ou só um aparelho, sem olhar a
// idade da última sondagem; uma segunda sondagem espera a primeira acabar.
func TestProbeNow(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	// Sem varredura ainda: nada para sondar.
	if _, err := c.ProbeNow(ctx, "net_default", "", ""); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("sem varredura: %v", err)
	}
	sr := proto.ScanResult{Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
		AgentIP: "192.168.9.2", GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
		Devices: []proto.ScanDevice{{IP: "192.168.9.1", MAC: "00:11:22:33:44:55", IsGateway: true, Sources: []string{proto.SourceARPSweep}},
			{IP: "192.168.9.5", MAC: "00:11:22:33:44:66", Sources: []string{proto.SourceARPSweep}}}}}}
	data, _ := json.Marshal(sr)
	// Rodada antiga (não dispara a sondagem automática).
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan,
		ObservedAt: time.Now().Add(-time.Hour).UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()

	reqs, err := c.ProbeNow(ctx, "net_default", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || reqs[0].Targets != 2 {
		t.Fatalf("pedidos = %+v", reqs)
	}
	if ev := <-sub.C; ev.Type != EventProbeStarted || ev.ProbeID != reqs[0].ProbeID || ev.Total != 2 {
		t.Fatalf("evento = %+v", ev)
	}
	if _, err := c.ProbeNow(ctx, "net_default", "", ""); !errors.Is(err, ErrProbeRunning) {
		t.Fatalf("segunda sondagem: %v", err)
	}
	// Resultado da sondagem libera a próxima.
	pd, _ := json.Marshal(proto.ProbeResult{ProbeID: reqs[0].ProbeID, StartedAt: time.Now().UnixMilli(), FinishedAt: time.Now().UnixMilli()})
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_2", Kind: proto.KindProbe,
		ObservedAt: time.Now().UnixMilli(), Data: pd}); err != nil {
		t.Fatal(err)
	}
	devs, err := e.ManualProbeTargets(ctx, devseed.AgentID, "", "")
	if err != nil || len(devs) != 2 {
		t.Fatalf("alvos = %v %v", devs, err)
	}
	list, err := e.Devices(ctx, "net_default")
	if err != nil {
		t.Fatal(err)
	}
	var devID string
	for _, d := range list {
		if d.IP == "192.168.9.5" {
			devID = d.ID
		}
	}
	if _, err := c.ProbeNow(ctx, "net_default", devID, "total"); !errors.Is(err, ErrBadProbeMode) {
		t.Fatalf("modo desconhecido: %v", err)
	}
	reqs, err = c.ProbeNow(ctx, "net_default", devID, proto.ProbeModeDeep)
	if err != nil || len(reqs) != 1 || reqs[0].Targets != 1 || reqs[0].Mode != proto.ProbeModeDeep {
		t.Fatalf("só um aparelho: %+v %v", reqs, err)
	}
	last := hub.sent[len(hub.sent)-1].payload.(proto.ProbePorts)
	if len(last.Targets) != 1 || last.Targets[0] != "192.168.9.5" || last.Mode != proto.ProbeModeDeep {
		t.Fatalf("enviado = %+v", last)
	}
	// O Profundo segura a vez do agente por mais tempo que o Rápido.
	c.mu.Lock()
	deadline := c.probing[devseed.AgentID]
	c.mu.Unlock()
	if d := time.Until(deadline); d < 45*time.Minute {
		t.Fatalf("prazo do Profundo = %s", d)
	}
	c.mu.Lock()
	delete(c.probing, devseed.AgentID)
	c.mu.Unlock()
	if _, err := c.ProbeNow(ctx, "net_default", "dev_inexistente", ""); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("aparelho inexistente: %v", err)
	}
	hub.connected = nil
	if _, err := c.ProbeNow(ctx, "net_default", "", ""); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("sem agente: %v", err)
	}
}
