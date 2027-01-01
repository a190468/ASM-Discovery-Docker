package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// authHub é um fakeHub em que o agente informa a versão e as redes.
type authHub struct {
	fakeHub
	info agents.AgentInfo
}

func (h *authHub) List() []agents.AgentInfo { return []agents.AgentInfo{h.info} }

func (h *authHub) types() []string {
	out := []string{}
	for _, s := range h.sent {
		out = append(out, s.typ)
	}
	h.sent = nil
	return out
}

func setupAuth(t *testing.T, info agents.AgentInfo) (*Control, *inventory.Engine, *authHub) {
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
	e := inventory.New(db, inventory.Options{Logger: log, RequireScanAuth: true})
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	info.ID, info.Connected = devseed.AgentID, true
	hub := &authHub{info: info}
	c := New(e, NewBroker(), log)
	c.SetHub(hub)
	return c, e, hub
}

const netKey = "00:11:22:33:44:55"

// Rede nova: a política não libera nada e "Varrer agora" é recusado; com a
// autorização, a lista vai na política e, com a repetição desligada, a primeira
// varredura é pedida.
func TestNewNetworkWaitsForAuthorization(t *testing.T) {
	ctx := context.Background()
	n := proto.LocalNetwork{Key: netKey, Interface: "eth0", Subnet: "192.168.9.0/24", GatewayMAC: netKey}
	c, e, hub := setupAuth(t, agents.AgentInfo{ScanAuth: true, Networks: []proto.LocalNetwork{n}})
	if err := c.AgentNetworksSeen(ctx, devseed.AgentID, hub.info.Networks); err != nil {
		t.Fatal(err)
	}
	p := c.AgentPolicy(ctx, devseed.AgentID, proto.Policy{})
	if p.ScanAuth == nil || len(p.ScanAuth.Networks) != 0 || p.AutoScanPaused {
		t.Fatalf("política antes = %+v", p)
	}
	if _, err := c.RunScan(ctx, "net_default"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("varrer sem autorização: %v", err)
	}
	if w, err := c.WaitingAuth(ctx, devseed.AgentID); err != nil || !w {
		t.Fatalf("aguardando = %v (%v)", w, err)
	}
	if len(hub.types()) != 0 {
		t.Fatal("nada deveria ir ao agente")
	}

	d := inventory.ScanDecision{Keys: []string{netKey}, Allow: true, Basis: inventory.BasisOwn, AuthorizedBy: "André"}
	if _, err := c.DecideScan(ctx, "net_default", d); err != nil {
		t.Fatal(err)
	}
	if got := hub.types(); !slices.Equal(got, []string{proto.TypePolicy}) {
		t.Fatalf("repetição ligada: %v", got)
	}
	if p := c.AgentPolicy(ctx, devseed.AgentID, proto.Policy{}); !slices.Equal(p.ScanAuth.Networks, []string{netKey}) {
		t.Fatalf("política depois = %+v", p.ScanAuth)
	}
	if err := e.SetAutoScan(ctx, "net_default", false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DecideScan(ctx, "net_default", d); err != nil {
		t.Fatal(err)
	}
	if got := hub.types(); !slices.Equal(got, []string{proto.TypePolicy, proto.TypeRunScan}) {
		t.Fatalf("repetição desligada: %v", got)
	}

	// Levado para outra rede: a autorização da anterior não vale lá.
	hub.info.Networks = []proto.LocalNetwork{{Key: "66:77:88:99:aa:bb"}}
	if _, err := c.RunScan(ctx, "net_default"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("outra rede: %v", err)
	}
	// Agente que o servidor não conhece: falha fechada.
	if p := c.AgentPolicy(ctx, "agt_nao_existe", proto.Policy{}); p.ScanAuth == nil || len(p.ScanAuth.Networks) != 0 {
		t.Fatalf("agente desconhecido = %+v", p.ScanAuth)
	}
}

// Agente antigo varre ao ligar: o resultado é descartado e a política reenviada
// desliga a varredura automática dele até alguém responder.
func TestOldAgentIsPausedUntilAuthorized(t *testing.T) {
	ctx := context.Background()
	c, _, hub := setupAuth(t, agents.AgentInfo{})
	if p := c.AgentPolicy(ctx, devseed.AgentID, proto.Policy{}); p.AutoScanPaused {
		t.Fatal("sem rede pendente não há o que pausar")
	}
	data, _ := json.Marshal(proto.ScanResult{ScanID: "s", Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
		GatewayMAC: netKey, Swept: true, Devices: []proto.ScanDevice{{IP: "192.168.9.5", MAC: "00:11:22:33:44:66"}}}}})
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan, ObservedAt: time.Now().UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	if len(hub.sent) != 1 || hub.sent[0].typ != proto.TypePolicy || !hub.sent[0].payload.(proto.Policy).AutoScanPaused {
		t.Fatalf("enviado = %+v", hub.sent)
	}
	if _, err := c.DecideScan(ctx, "net_default", inventory.ScanDecision{Keys: []string{netKey}, Allow: true, Basis: inventory.BasisOwn, AuthorizedBy: "x"}); err != nil {
		t.Fatal(err)
	}
	if last := hub.sent[len(hub.sent)-1]; last.typ != proto.TypePolicy || last.payload.(proto.Policy).AutoScanPaused {
		t.Fatalf("depois de autorizar = %+v", last)
	}
}
