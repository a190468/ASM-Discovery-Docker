package priority

import (
	"encoding/csv"
	"os"
	"slices"
	"testing"
)

// A árvore tem de ser igual à tabela publicada pelo CERT/CC (36 linhas).
func TestTreeMatchesCISA(t *testing.T) {
	fh, err := os.Open("testdata/cisa_coordinator_2_0_3.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	exploit := map[string]string{"none": ExploitNone, "public poc": ExploitPoC, "active": ExploitActive}
	class := map[string]Class{"track": Track, "track*": TrackStar, "attend": Attend, "act": Act}
	if len(rows) != 37 {
		t.Fatalf("linhas = %d", len(rows))
	}
	for _, r := range rows[1:] {
		if got := treeClass(exploit[r[1]], r[2] == "yes", r[3] == "total", r[4]); got != class[r[5]] {
			t.Errorf("%v: %s", r, got)
		}
	}
}

// Falha já usada em ataques fica no mínimo em Attend; o resto é a árvore.
func TestDecideFloor(t *testing.T) {
	raised := 0
	for _, e := range []string{ExploitNone, ExploitPoC, ExploitActive} {
		for _, auto := range []bool{false, true} {
			for _, total := range []bool{false, true} {
				for _, imp := range []string{Low, Medium, High} {
					tree := treeClass(e, auto, total, imp)
					got, cisa := Decide(e, auto, total, imp)
					switch {
					case e == ExploitActive && tree == Track:
						raised++
						if got != Attend || cisa != Track {
							t.Errorf("%s %v %v %s = %s (%s)", e, auto, total, imp, got, cisa)
						}
					case got != tree || cisa != "":
						t.Errorf("%s %v %v %s = %s (%s), árvore %s", e, auto, total, imp, got, cisa, tree)
					}
				}
			}
		}
	}
	if raised != 3 {
		t.Errorf("linhas alteradas = %d, quero 3", raised)
	}
}

func TestImportance(t *testing.T) {
	for _, c := range []struct {
		stop, leak, want string
		assumed          bool
	}{
		{"", "", Medium, true}, {High, "", High, false}, {"", High, High, false}, {Low, High, High, false},
		{Low, Low, Low, false}, {Low, "", Medium, true}, {Medium, "", Medium, true}, {Medium, Low, Medium, false},
	} {
		if got, as := Importance(c.stop, c.leak); got != c.want || as != c.assumed {
			t.Errorf("%q/%q = %s %v", c.stop, c.leak, got, as)
		}
	}
}

func TestFromVector(t *testing.T) {
	for v, want := range map[string][3]bool{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":                    {true, true, true},
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":                    {false, true, true},
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N":                    {true, false, true},
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": {true, true, true},
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N": {false, false, true},
		"AV:N/AC:L/Au:N/C:C/I:C/A:C":                                      {true, true, true},
		"AV:N/AC:M/Au:N/C:P/I:P/A:P":                                      {false, false, true},
		"":                                                                {}, "lixo": {}, "CVSS:3.1/AV:N/AC:L": {},
	} {
		a, tot, ok := fromVector(v)
		if got := [3]bool{a, tot, ok}; got != want {
			t.Errorf("%q = %v, quero %v", v, got, want)
		}
	}
}

func TestOrder(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	want := []*Item{
		{Class: Act, CVE: "CVE-1"},
		{Class: Attend, CVE: "CVE-9", Exposed: true, EPSS: f(0.01)},
		{Class: Attend, CVE: "CVE-8", EPSS: f(0.9), CVSS: f(4)},
		{Class: Attend, CVE: "CVE-7", EPSS: f(0.1), CVSS: f(9)},
		{Class: Attend, CVE: "CVE-6", EPSS: f(0.1), CVSS: f(8)},
		{Class: Attend, CVE: "CVE-2", CVSS: f(10)}, // sem EPSS vem depois
		{Class: Attend, CVE: "CVE-3", DeviceID: "a"},
		{Class: Attend, CVE: "CVE-3", DeviceID: "b"},
		{Class: TrackStar}, {Class: Track, Exposed: true, EPSS: f(1)},
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, compare)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("posição %d: %+v", i, got[i])
		}
	}
}
