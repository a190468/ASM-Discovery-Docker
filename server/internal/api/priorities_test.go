package api

import (
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/priority"
)

func TestPriorities(t *testing.T) {
	var hits, epssDown atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write([]byte(`{"catalogVersion":"1","vulnerabilities":[{"cveID":"CVE-2024-9999","dateAdded":"2024-01-01"}]}`))
		case "/cves/2024/0xxx/CVE-2024-0001.json":
			_, _ = w.Write([]byte(`{"dataType":"CVE_RECORD","containers":{"cna":{"providerMetadata":{"shortName":"acme"},
				"metrics":[{"cvssV3_1":{"baseScore":9.1,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
				"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"timestamp":"2024-02-01T00:00:00Z",
				"options":[{"Exploitation":"active"},{"Automatable":"no"},{"Technical Impact":"total"}]}}}]}]}}`))
		case "/epss.csv.gz":
			if epssDown.Load() == 1 {
				http.Error(w, "fora", http.StatusBadGateway)
				return
			}
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("#model_version:v1,score_date:2026-12-31T00:00:00Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.97\n"))
			_ = gz.Close()
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	epssDown.Store(1)
	// O serviço usa o mesmo banco da API: recria o roteador com ele.
	var opts Options
	env := newAPI(t, true, func(o *Options) { opts = *o })
	nvd := ai.NewNVD(env.db.DB, fake.URL, nil, nil)
	opts.Priority = priority.NewService(t.Context(), priority.Options{DB: env.db.DB, Engine: env.inv,
		KEV: fwvuln.NewKEV(nvd, []string{fake.URL + "/kev.json"}, nil), RecordURL: fake.URL + "/cves", EPSSURL: fake.URL + "/epss.csv.gz"})
	env.h = NewRouter(opts)
	c := env.login("admin", adminPass)
	const base = "/api/networks/net_default/priorities"
	get := func() priority.View {
		t.Helper()
		return decode[priority.View](t, env.do(http.MethodGet, base, "", withCookie(c)))
	}
	refresh := func(want int) {
		t.Helper()
		if rec := env.do(http.MethodPost, base+"/refresh", "{}", withCookie(c)); rec.Code != want {
			t.Fatalf("atualizar: %d %s", rec.Code, rec.Body)
		}
		for range 200 {
			if !get().Running {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("não terminou")
	}

	v := get()
	if len(v.Items) != 0 || v.Analyzed != 0 || v.Devices == 0 || v.OtherFindings == 0 || len(v.Due.CVEs) != 0 || v.Due.EPSS {
		t.Fatalf("sem análise: %+v", v)
	}
	refresh(http.StatusConflict) // nada a consultar: nada sai

	devs, err := env.inv.Devices(t.Context(), "net_default")
	if err != nil {
		t.Fatal(err)
	}
	dev := map[string]inventory.Device{}
	for _, d := range devs {
		dev[d.IP] = d
	}
	analysis := func(id, at, level, result, cands string) {
		t.Helper()
		if _, err := env.db.Exec(`INSERT INTO vuln_analyses (network_id, device_id, analyzed_at, level, model, status, candidates_json, result_json,
			sent_hash, sent_bytes) VALUES ('net_default', ?, ?, ?, 'm', 'ok', ?, ?, 'h', 1)`, id, at, level, cands, result); err != nil {
			t.Fatal(err)
		}
	}
	mac, dvr := dev["192.168.50.12"], dev["192.168.50.77"]
	analysis(mac.ID, "2026-12-01T00:00:00.000Z", "padrao", `{"findings":[{"cve_id":"CVE-2020-7777","applies":"sim","cvss":10}]}`, `[]`) // análise antiga não conta
	analysis(mac.ID, "2026-12-02T00:00:00.000Z", "padrao", `{"findings":[
		{"cve_id":"CVE-2024-0001","applies":"sim","cvss":9.8},{"cve_id":"CVE-2023-0002","applies":"provavel","cvss":5.3},
		{"cve_id":"CVE-2022-0003","applies":"improvavel","cvss":10}]}`,
		`[{"id":"CVE-2023-0002","cvss":5.3,"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}]`)
	analysis(mac.ID, "2026-12-03T00:00:00.000Z", "scan", `{"findings":[]}`, `[]`) // Scan ativo não apaga a análise
	analysis(dvr.ID, "2026-12-02T00:00:00.000Z", "padrao", `{"findings":[{"cve_id":"CVE-2023-0002","applies":"sim","cvss":5.3}]}`, `[]`)

	before := hits.Load()
	v = get()
	if hits.Load() != before {
		t.Fatal("ler a fila foi à internet")
	}
	if len(v.Items) != 3 || v.Analyzed != 2 || strings.Join(v.Due.CVEs, ",") != "CVE-2023-0002,CVE-2024-0001" || !v.Due.EPSS || v.FactsAt != "" {
		t.Fatalf("fila: %+v", v)
	}
	// A regra UPnP do roteador expõe o .77: desempata na frente.
	if it := v.Items[0]; it.DeviceID != dvr.ID || !it.Exposed || it.ImpactBasis != priority.BasisAssumed || it.ClassIfHigh != priority.Attend {
		t.Fatalf("1º: %+v", it)
	}

	// EPSS fora do ar: o resto entra, e a tela sabe qual fonte falhou.
	refresh(http.StatusAccepted)
	v = get()
	if len(v.Errors) != 1 || len(v.Due.CVEs) != 0 || !v.Due.EPSS {
		t.Fatalf("EPSS fora: %+v", v)
	}
	epssDown.Store(0)
	refresh(http.StatusAccepted)
	v = get()
	top := v.Items[0]
	if len(v.Errors) != 0 || v.FactsAt == "" || top.CVE != "CVE-2024-0001" || top.Class != priority.Attend || top.ClassIfHigh != priority.Act ||
		top.ExploitationBasis != priority.BasisCISA || *top.EPSS != 0.5 || *top.CVSS != 9.1 || top.CVSSSource != "acme" {
		t.Fatalf("completa: %+v %+v", v, top)
	}
	// 404 no registro: vale o vetor do NVD, guardado na análise.
	for _, it := range v.Items {
		if it.DeviceID == mac.ID && it.CVE == "CVE-2023-0002" && (it.ImpactBasis != priority.BasisCVSS || it.CVSSSource != "NVD" || it.Confirmed) {
			t.Fatalf("vetor: %+v", it)
		}
	}
	// A pior das duas respostas vale: vazamento alto leva a "corrigir agora".
	high, low := "high", "low"
	if _, err := env.inv.EditDevice(t.Context(), mac.ID, inventory.EditInput{Criticality: &low, Leak: &high}); err != nil {
		t.Fatal(err)
	}
	if top = get().Items[0]; top.Class != priority.Act || top.ImportanceAssumed || top.ClassIfHigh != "" {
		t.Fatalf("importância alta: %+v", top)
	}
	var n int
	if err := env.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'priority.refresh'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("auditoria: %d %v", n, err)
	}
}
