package fwvuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestParseAndCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0.2", "1.0.10", -1},
		{"V1.2 Build 220101", "1.2.0", 0},
		{"3.16.0 0.9.1 v6016.0 Build 211011", "3.16.1", -1},
		{"2.0", "1.9.9", 1},
		{"1.1.0_build_20230101", "1.1.0", 0},
	} {
		if got := CompareVersions(ParseVersion(tc.a), ParseVersion(tc.b)); got != tc.want {
			t.Errorf("%s vs %s = %d", tc.a, tc.b, got)
		}
	}
	if ParseVersion("sem número") != nil {
		t.Error("sem número deveria ser nil")
	}
}

func TestContainsModel(t *testing.T) {
	for _, tc := range []struct {
		product, model string
		want           bool
	}{
		{"Archer C7 Routers", "Archer C7", true},
		{"Archer C64", "Archer C6", false},
		{"TL-WR840N", "TL-WR840N", true},
		{"Multiple Routers", "Archer C7", false},
	} {
		if got := containsModel(tc.product, tc.model); got != tc.want {
			t.Errorf("%q/%q = %v", tc.product, tc.model, got)
		}
	}
}

const cpeBody = `{"products":[
 {"cpe":{"cpeName":"cpe:2.3:o:tp-link:archer_c6_firmware:1.0.2:*:*:*:*:*:*:*"}},
 {"cpe":{"cpeName":"cpe:2.3:o:tp-link:archer_c6_firmware:1.3.6:*:*:*:*:*:*:*"}},
 {"cpe":{"cpeName":"cpe:2.3:h:tp-link:archer_c6:3.0:*:*:*:*:*:*:*"}},
 {"cpe":{"cpeName":"cpe:2.3:o:tp-link:archer_c64_firmware:1.0:*:*:*:*:*:*:*"}}]}`

// 4 CVEs: KEV até 1.3.6; comum só na 1.0.2 exata; corrigida antes (≤ 1.0.0);
// sem configurations (atraso do NVD).
const cveBody = `{"totalResults":4,"vulnerabilities":[
 {"cve":{"id":"CVE-2023-1389","published":"2023-03-15T00:00:00","cisaExploitAdd":"2023-05-01","cisaActionDue":"2023-05-22",
  "descriptions":[{"lang":"en","value":"Command injection."}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.8,"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:tp-link:archer_c6_firmware:*:*:*:*:*:*:*:*","versionEndExcluding":"1.3.6"}]},
   {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:h:tp-link:archer_c6:3.0:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2022-0002","published":"2022-01-01T00:00:00",
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":6.5,"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:tp-link:archer_c6_firmware:1.0.2:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2020-0003","published":"2020-01-01T00:00:00",
  "metrics":{"cvssMetricV2":[{"baseSeverity":"HIGH","cvssData":{"baseScore":7.5}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:tp-link:archer_c6_firmware:*:*:*:*:*:*:*:*","versionEndIncluding":"1.0.0"}]}]}]}},
 {"cve":{"id":"CVE-2025-0004","published":"2025-06-01T00:00:00"}}]}`

const kevBody = `{"catalogVersion":"2026.12.19","vulnerabilities":[
 {"cveID":"CVE-2023-1389","vendorProject":"TP-Link","product":"Archer AX21","dateAdded":"2023-05-01","dueDate":"2023-05-22","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-2020-0003","vendorProject":"TP-Link","product":"Archer C6","dateAdded":"2021-11-03","dueDate":"2022-05-03","knownRansomwareCampaignUse":"Unknown"},
 {"cveID":"CVE-2019-9999","vendorProject":"TP-Link","product":"Archer C6 Routers","dateAdded":"2022-01-01","dueDate":"2022-02-01","shortDescription":"Old flaw."},
 {"cveID":"CVE-2018-1111","vendorProject":"D-Link","product":"Archer C6","dateAdded":"2022-01-01"}]}`

type fake struct {
	srv           *httptest.Server
	cpe, cve, kev atomic.Int32
	cpeQueries    []string
	kevFail       atomic.Bool
}

func newFake(t *testing.T) *fake {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/json/cpes/2.0":
			f.cpe.Add(1)
			f.cpeQueries = append(f.cpeQueries, r.URL.Query().Get("keywordSearch"))
			_, _ = w.Write([]byte(cpeBody))
		case r.URL.Path == "/rest/json/cves/2.0":
			f.cve.Add(1)
			if !strings.HasPrefix(r.URL.Query().Get("virtualMatchString"), "cpe:2.3:o:tp-link:archer_c6_firmware") &&
				!strings.HasPrefix(r.URL.Query().Get("virtualMatchString"), "cpe:2.3:h:tp-link:archer_c6") {
				_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
				return
			}
			_, _ = w.Write([]byte(cveBody))
		case r.URL.Path == "/kev.json":
			f.kev.Add(1)
			if f.kevFail.Load() {
				http.Error(w, "x", http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(kevBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type clock struct{ t atomic.Pointer[time.Time] }

func (c *clock) now() time.Time { return *c.t.Load() }
func (c *clock) add(d time.Duration) {
	n := c.now().Add(d)
	c.t.Store(&n)
}

func newLookup(t *testing.T, f *fake) (*Lookup, *clock) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := &clock{}
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	c.t.Store(&start)
	nvd := ai.NewNVD(db.DB, f.srv.URL, nil, c.now)
	nvd.SetGap(0)
	return &Lookup{NVD: nvd, KEV: NewKEV(nvd, []string{f.srv.URL + "/kev.json"}, nil)}, c
}

func byID(r Result) map[string]CVE {
	m := map[string]CVE{}
	for _, c := range r.CVEs {
		m[c.ID] = c
	}
	return m
}

func TestLookupWithVersion(t *testing.T) {
	f := newFake(t)
	l, c := newLookup(t, f)
	ctx := context.Background()
	r := l.Run(ctx, Input{Vendor: "TP-LINK TECHNOLOGIES CO.,LTD.", Models: []string{"Archer C6"}, Version: "1.0.2 Build 20200101"}, c.now(), nil)
	if r.State != StateAffectedKEV {
		t.Fatalf("estado %s: %+v", r.State, r)
	}
	// archer_c64 fica de fora; firmware antes do hardware.
	if strings.Join(r.Products, ",") != "cpe:2.3:o:tp-link:archer_c6_firmware,cpe:2.3:h:tp-link:archer_c6" {
		t.Fatalf("produtos: %v", r.Products)
	}
	m := byID(r)
	if k := m["CVE-2023-1389"]; k.Status != CVEAffected || k.KEVAdded != "2023-05-01" || !k.Ransomware || k.Why != "< 1.3.6" || k.Fixed != "1.3.6" {
		t.Errorf("KEV: %+v", k)
	}
	if k := m["CVE-2022-0002"]; k.Status != CVEAffected || k.Why != "= 1.0.2" || k.KEVAdded != "" {
		t.Errorf("exata: %+v", k)
	}
	if k := m["CVE-2020-0003"]; k.Status != CVENotAffected || k.Why != "> 1.0.0" || k.KEVAdded != "2021-11-03" || k.CVSS != 7.5 {
		t.Errorf("corrigida: %+v", k)
	}
	if k := m["CVE-2025-0004"]; k.Status != CVEUnknown {
		t.Errorf("sem faixa: %+v", k)
	}
	// Do catálogo KEV, que o NVD não liga ao produto (D-Link fica de fora).
	if k := m["CVE-2019-9999"]; !k.FromKEV || k.Status != CVEUnknown {
		t.Errorf("só KEV: %+v", k)
	}
	if _, ok := m["CVE-2018-1111"]; ok {
		t.Error("outro fabricante entrou")
	}
	if r.Counts != (Counts{Total: 5, Affected: 2, NotAffected: 1, Unknown: 2, KEV: 3, KEVAffected: 1, KEVUnknown: 1}) {
		t.Errorf("contagem: %+v", r.Counts)
	}
	if r.CVEs[0].ID != "CVE-2023-1389" {
		t.Errorf("ordem: %v", r.CVEs[0].ID)
	}
	if f.cpe.Load() != 1 || f.cve.Load() != 2 || f.kev.Load() != 1 || f.cpeQueries[0] != "archer c6" {
		t.Errorf("chamadas: cpe=%d cve=%d kev=%d %v", f.cpe.Load(), f.cve.Load(), f.kev.Load(), f.cpeQueries)
	}

	// Mesma busca: tudo do cache (NVD 7 dias, KEV 1 dia).
	_ = l.Run(ctx, Input{Vendor: "TP-Link", Models: []string{"Archer C6"}, Version: "1.3.6"}, c.now(), nil)
	if f.cpe.Load() != 1 || f.cve.Load() != 2 || f.kev.Load() != 1 {
		t.Errorf("cache: cpe=%d cve=%d kev=%d", f.cpe.Load(), f.cve.Load(), f.kev.Load())
	}
	if got := l.KEV.Added("cve-2023-1389"); got != "2023-05-01" {
		t.Errorf("Added: %q", got)
	}
}

func TestLookupStates(t *testing.T) {
	f := newFake(t)
	l, c := newLookup(t, f)
	ctx := context.Background()
	in := Input{Vendor: "TP-Link", Models: []string{"Archer C6"}}
	if r := l.Run(ctx, in, c.now(), nil); r.State != StateModelKEV || r.VersionOK {
		t.Errorf("sem versão: %s", r.State)
	}
	in.Version = "1.4.0"
	if r := l.Run(ctx, in, c.now(), nil); r.State != StateUnknownKEV {
		t.Errorf("versão nova com KEV sem faixa: %s %+v", r.State, r.Counts)
	}
	in.Version = "beta"
	if r := l.Run(ctx, in, c.now(), nil); r.State != StateModelKEV || len(r.Notes) == 0 || r.Notes[0] != "version_unparsed" {
		t.Errorf("versão sem número: %s %v", r.State, r.Notes)
	}
	if r := l.Run(ctx, Input{Vendor: "Huawei", Models: []string{"HG8245"}}, c.now(), nil); r.State != StateNotInNVD {
		t.Errorf("fora do NVD: %s", r.State)
	}
	if r := l.Run(ctx, Input{}, c.now(), nil); r.State != StateNoModel {
		t.Errorf("sem modelo: %s", r.State)
	}
	// KEV: depois de 1 dia baixa de novo; se falhar, usa a cópia (até 7 dias).
	c.add(25 * time.Hour)
	f.kevFail.Store(true)
	r := l.Run(ctx, in, c.now(), nil)
	failed := false
	for _, n := range r.Notes {
		failed = failed || strings.HasPrefix(n, "kev_failed")
	}
	if f.kev.Load() != 2 || r.KEV.Count != 4 || r.KEV.Fresh || !failed {
		t.Errorf("KEV velho: %d %+v %v", f.kev.Load(), r.KEV, r.Notes)
	}
}

func TestLookupNVDDown(t *testing.T) {
	f := newFake(t)
	l, c := newLookup(t, f)
	f.srv.Close()
	r := l.Run(context.Background(), Input{Vendor: "TP-Link", Models: []string{"Archer C6"}}, c.now(), nil)
	if r.State != StateError {
		t.Fatalf("estado: %s %v", r.State, r.Notes)
	}
}
