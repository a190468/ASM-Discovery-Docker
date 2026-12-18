package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
)

func TestRunRisksAndInternetDB(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	hub := &fakeHub{connected: []string{devseed.AgentID}}
	c.SetHub(hub)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	// Sem portas conhecidas e sem consentimento: nada a verificar.
	if _, err := c.RunRisks(ctx, "net_default"); !errors.Is(err, ErrNoRiskTasks) {
		t.Fatalf("vazio: %v", err)
	}
	sr := proto.ScanResult{ScanID: "s1", Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.9.0/24",
		AgentIP: "192.168.9.2", GatewayIP: "192.168.9.1", GatewayMAC: "00:11:22:33:44:55", Swept: true,
		Devices: []proto.ScanDevice{{IP: "192.168.9.1", MAC: "00:11:22:33:44:55", IsGateway: true, Sources: []string{proto.SourceARPSweep}}}}}}
	data, _ := json.Marshal(sr)
	old := time.Now().Add(-time.Hour).UnixMilli()
	if _, err := e.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_1", Kind: proto.KindScan, ObservedAt: old, Data: data}); err != nil {
		t.Fatal(err)
	}
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()

	reqs, err := c.RunRisks(ctx, "net_default")
	if err != nil || len(reqs) != 1 || reqs[0].PublicIP || reqs[0].Tasks != 1 {
		t.Fatalf("%v %+v", err, reqs)
	}
	hub.mu.Lock()
	rc, _ := hub.sent[len(hub.sent)-1].payload.(proto.RiskCheck)
	hub.mu.Unlock()
	if rc.PublicIP || len(rc.Tasks) != 1 || rc.Tasks[0].Check != proto.RiskCheckUPnPIGD {
		t.Fatalf("enviado %+v", rc)
	}
	if ev := <-sub.C; ev.Type != EventRiskStarted {
		t.Fatalf("evento %+v", ev)
	}

	// Com consentimento: pede o IP público e consulta o InternetDB.
	var gotPath, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotUA = r.URL.Path, r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(`{"ip":"8.8.8.8","ports":[23,443],"vulns":[],"tags":[]}`))
	}))
	defer srv.Close()
	c.SetInternetDB(srv.URL+"/", srv.Client())
	if err := e.SetInternetConsent(ctx, "net_default", true); err != nil {
		t.Fatal(err)
	}
	reqs, err = c.RunRisks(ctx, "net_default")
	if err != nil || !reqs[0].PublicIP {
		t.Fatalf("%v %+v", err, reqs)
	}
	<-sub.C
	res, _ := json.Marshal(proto.RiskResult{CheckID: reqs[0].CheckID,
		PublicIP: &proto.PublicIPInfo{Status: proto.PublicIPOK, IP: "8.8.8.8"}})
	if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_k", Kind: proto.KindRisk,
		ObservedAt: time.Now().UnixMilli(), Data: res}); err != nil {
		t.Fatal(err)
	}
	if ev := <-sub.C; ev.Type != EventRiskFinished || ev.CheckID != reqs[0].CheckID {
		t.Fatalf("evento %+v", ev)
	}
	select {
	case ev := <-sub.C:
		if ev.Type != EventInternetFinished {
			t.Fatalf("evento %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("InternetDB não consultado")
	}
	if gotPath != "/8.8.8.8" || !strings.HasPrefix(gotUA, "asm-server") {
		t.Fatalf("pedido %q %q", gotPath, gotUA)
	}
	v, err := e.Risks(ctx, "net_default")
	if err != nil || v.Internet == nil || v.Internet.Status != "ok" || v.Counts["inet_ports"] != 2 || v.Counts["high"] != 1 {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestInternetDBNotQueriedWithoutConsent(t *testing.T) {
	ctx := context.Background()
	c, e, b := setup(t)
	if err := e.AgentEnrolled(ctx, devseed.AgentID, "pi", "t", ""); err != nil {
		t.Fatal(err)
	}
	var called atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true) }))
	defer srv.Close()
	c.SetInternetDB(srv.URL+"/", srv.Client())
	sub := b.Subscribe([]string{"net_default"})
	defer sub.Close()
	for i, ip := range []string{"8.8.8.8", "192.168.0.1"} {
		if i == 1 {
			_ = e.SetInternetConsent(ctx, "net_default", true) // IP privado: nunca consulta
		}
		res, _ := json.Marshal(proto.RiskResult{CheckID: "k", PublicIP: &proto.PublicIPInfo{Status: proto.PublicIPOK, IP: ip}})
		if _, err := c.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_" + ip, Kind: proto.KindRisk,
			ObservedAt: time.Now().UnixMilli(), Data: res}); err != nil {
			t.Fatal(err)
		}
		<-sub.C
	}
	time.Sleep(100 * time.Millisecond)
	if called.Load() {
		t.Fatal("InternetDB consultado sem consentimento ou com IP privado")
	}
}
