package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestRouterFirmwareVulns(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/json/cpes/2.0":
			_, _ = w.Write([]byte(`{"products":[{"cpe":{"cpeName":"cpe:2.3:o:tp-link:archer_c6_firmware:1.0:*:*:*:*:*:*:*"}}]}`))
		case "/rest/json/cves/2.0":
			_, _ = w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2023-1389","cisaExploitAdd":"2023-05-01",
			"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:tp-link:archer_c6_firmware:*:*:*:*:*:*:*:*","versionEndExcluding":"1.3.6"}]}]}]}}]}`))
		case "/kev.json":
			_, _ = w.Write([]byte(`{"catalogVersion":"1","vulnerabilities":[{"cveID":"CVE-2023-1389","vendorProject":"TP-Link","product":"Archer AX21","dateAdded":"2023-05-01"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	nvd := ai.NewNVD(db.DB, fake.URL, nil, nil)
	nvd.SetGap(0)
	env := newAPI(t, true, func(o *Options) {
		o.Firmware = fwvuln.NewService(t.Context(), &fwvuln.Lookup{NVD: nvd, KEV: fwvuln.NewKEV(nvd, []string{fake.URL + "/kev.json"}, nil)},
			o.Inventory, nil)
	})
	c := env.login("admin", adminPass)
	type resp struct{ Routers []inventory.RouterInfo }
	got := decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/router", "", withCookie(c)))
	rid, gw := got.Routers[0].RouterID, got.Routers[0].GatewayIP

	data, _ := json.Marshal(proto.RouterResult{CheckID: "r1", GatewayIP: gw, GatewayIsDefault: true, UPnP: proto.UPnPYes,
		Manufacturer: "TP-LINK", ModelName: "Archer C6"})
	if _, err := env.inv.Ingest(t.Context(), devseed.AgentID, &proto.Result{ResultID: "res_r1", Kind: proto.KindRouter,
		ObservedAt: time.Now().UnixMilli(), Data: data}); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/router/firmware", `{"router_id":"`+rid+`","version":"1.0.2"}`,
		withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("versão: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPut, "/api/networks/net_default/router/firmware", `{"router_id":"`+rid+`","version":"`+strings.Repeat("9", 81)+`"}`,
		withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("versão longa: %d", rec.Code)
	}

	// Prévia: o que vai sair (nada sai ainda).
	pv := decode[fwvuln.Preview](t, env.do(http.MethodGet, "/api/networks/net_default/router/vulns/preview?router_id="+rid, "", withCookie(c)))
	if strings.Join(pv.Queries, ",") != "archer c6" || pv.NVDHost != fwvuln.HostNVD || len(pv.KEVHosts) != 1 || pv.Version != "1.0.2" {
		t.Fatalf("prévia: %+v", pv)
	}

	if rec := env.do(http.MethodPost, "/api/networks/net_default/router/vulns", `{"router_id":"`+rid+`"}`, withCookie(c)); rec.Code != http.StatusAccepted {
		t.Fatalf("consultar: %d %s", rec.Code, rec.Body.String())
	}
	var ri inventory.RouterInfo
	for range 100 {
		ri = decode[resp](t, env.do(http.MethodGet, "/api/networks/net_default/router", "", withCookie(c))).Routers[0]
		if !ri.VulnsRunning && ri.Vulns != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var res fwvuln.Result
	if err := json.Unmarshal(ri.Vulns, &res); err != nil || res.State != fwvuln.StateAffectedKEV {
		t.Fatalf("resultado: %s %v", ri.Vulns, err)
	}
	fs, _ := env.inv.Findings(t.Context(), "net_default")
	found := false
	for _, f := range fs {
		found = found || (f.RuleKey == inventory.RuleRouterKEV && f.Status == "open" && f.Confidence == "certain")
	}
	if !found {
		t.Fatalf("achado router_kev: %+v", fs)
	}
	var n int
	if err := env.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'router.vulns_lookup'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auditoria: %d %v", n, err)
	}
}
