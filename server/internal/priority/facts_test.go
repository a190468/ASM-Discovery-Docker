package priority

import (
	"strings"
	"testing"
)

func TestRecordPath(t *testing.T) {
	for id, want := range map[string]string{"CVE-2024-3400": "/2024/3xxx/CVE-2024-3400.json", "CVE-2021-44228": "/2021/44xxx/CVE-2021-44228.json",
		"CVE-2017-0144": "/2017/0xxx/CVE-2017-0144.json", "CVE-2024-1/../x": "", "cve": ""} {
		if got, _ := recordPath(id); got != want {
			t.Errorf("%s = %q", id, got)
		}
	}
}

// Recorte do registro real da CVE-2017-0144: quem emitiu não deu nota, a CISA sim.
const record = `{"dataType":"CVE_RECORD","containers":{"cna":{"providerMetadata":{"shortName":"microsoft"}},
"adp":[{"providerMetadata":{"shortName":"CVE"}},{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[
{"cvssV3_1":{"baseScore":8.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}},
{"other":{"type":"ssvc","content":{"timestamp":"2022-02-07T00:00:00+00:00","options":[{"Exploitation":"active"},{"Automatable":"no"},{"Technical Impact":"total"}]}}},
{"other":{"type":"kev","content":{"dateAdded":"2022-02-10"}}}]}]}}`

func TestParseRecord(t *testing.T) {
	f, err := parseRecord([]byte(record))
	if err != nil {
		t.Fatal(err)
	}
	if f.Exploitation != ExploitActive || f.Automatable == nil || *f.Automatable || f.Total == nil || !*f.Total ||
		f.KEVAdded != "2022-02-10" || *f.CVSS != 8.8 || f.CVSSSource != "CISA-ADP" || !strings.HasPrefix(f.Vector, "CVSS:3.1/") {
		t.Fatalf("%+v", f)
	}
	// Texto livre de outro publicador não vira avaliação da CISA.
	f, err = parseRecord([]byte(`{"dataType":"CVE_RECORD","containers":{"cna":{"providerMetadata":{"shortName":"apache"},
		"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"}]}}},{"other":{"type":"unknown","content":{"other":"critical"}}}]}}}`))
	if err != nil || f.Exploitation != "" || f.CVSS != nil {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := parseRecord([]byte(`{"x":1}`)); err == nil {
		t.Fatal("aceitou outro JSON")
	}
}

func TestParseEPSS(t *testing.T) {
	const head = "#model_version:v2026.06.15,score_date:2026-10-18T12:03:10Z\ncve,epss,percentile\n"
	rows, date, err := parseEPSS(strings.NewReader(head+"CVE-2017-0144,0.94,0.999\nCVE-2024-1,0.1,0.2\n"), map[string]bool{"CVE-2017-0144": true, "CVE-9": true})
	if err != nil || date != "2026-10-18" || len(rows) != 1 || rows["CVE-2017-0144"] != (epssRow{0.94, 0.999}) {
		t.Fatalf("%v %s %v", rows, date, err)
	}
	for _, bad := range []string{"", head, "<html>", head + "CVE-2017-0144,NaN,0.1\n", "cve,epss,percentile\nCVE-1,0.1,0.1\n"} {
		if _, _, err := parseEPSS(strings.NewReader(bad), map[string]bool{"CVE-2017-0144": true}); err == nil {
			t.Errorf("aceitou %q", bad)
		}
	}
}
