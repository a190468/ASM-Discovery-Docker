package vendors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto/oui"
)

const header = "Registry,Assignment,Organization Name,Organization Address\r\n"

// Base sintética do tamanho da real (a queda máxima é 2% sobre a embutida).
func csvs(n int) map[string]string {
	var mal strings.Builder
	mal.WriteString(header)
	for i := range n {
		fmt.Fprintf(&mal, "MA-L,%06X,Fab %d,Rua\r\n", i, i)
	}
	mal.WriteString("MA-L,B827EB,Raspberry Pi Novo,Rua\r\n")
	return map[string]string{
		"/oui/oui.csv":     mal.String(),
		"/oui28/mam.csv":   header + "MA-M,70B3D5F,Fabricante MA-M,Rua\r\n",
		"/oui36/oui36.csv": header + "MA-S,70B3D5F2A,Fabricante MA-S,Rua\r\n",
	}
}

type fake struct {
	files  map[string]string
	status map[string]int
	hits   []string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits = append(f.hits, r.URL.Path)
	if r.Header.Get("User-Agent") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if c := f.status[r.URL.Path]; c != 0 {
		w.WriteHeader(c)
		return
	}
	body, ok := f.files[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write([]byte(body))
}

func newStore(t *testing.T, f *fake, dir string) *Store {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	ieee := []Source{
		{URL: srv.URL + "/oui/oui.csv", What: "ma_l"},
		{URL: srv.URL + "/oui28/mam.csv", What: "ma_m"},
		{URL: srv.URL + "/oui36/oui36.csv", What: "ma_s"},
	}
	proj := Source{URL: srv.URL + "/proj/oui.tsv.gz", What: "project"}
	s, err := Open(Options{Dir: dir, IEEE: ieee, Project: &proj, Client: srv.Client(),
		Now: func() time.Time { return time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEmbutida(t *testing.T) {
	s := newStore(t, &fake{}, "")
	i := s.Info()
	if i.Origin != OriginEmbedded || i.Prefixes < MinPrefixes || i.Date == "" || i.MAM == 0 {
		t.Fatalf("info: %+v", i)
	}
	if got := s.Lookup("b8:27:eb:00:00:01"); !strings.Contains(got, "Raspberry") {
		t.Fatalf("lookup: %q", got)
	}
	if s.Lookup("3a:1f:9e:44:55:66") != "" || s.Lookup("lixo") != "" {
		t.Fatal("MAC privado ou inválido devolveu fabricante")
	}
	if n := len(s.Sources()); n != 4 {
		t.Fatalf("fontes: %d", n)
	}
}

func TestDownloadIEEE(t *testing.T) {
	dir := t.TempDir()
	f := &fake{files: csvs(56000)}
	s := newStore(t, f, dir)
	res, err := s.Download(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Info.Origin != OriginIEEE || res.Info.By != "admin" || res.Info.Date != "2099-01-02" || res.IEEEError != "" {
		t.Fatalf("resultado: %+v", res)
	}
	if s.Lookup("b8:27:eb:00:00:01") != "Raspberry Pi Novo" || s.Lookup("70:b3:d5:f2:a0:01") != "Fabricante MA-S" {
		t.Fatal("base nova não entrou")
	}
	// Reabrir usa a salva (data mais nova que a embutida).
	s2 := newStore(t, &fake{}, dir)
	if i := s2.Info(); i.Origin != OriginIEEE || s2.Lookup("b8:27:eb:00:00:01") != "Raspberry Pi Novo" {
		t.Fatalf("reaberta: %+v", i)
	}
}

func TestDownloadReservaDoProjeto(t *testing.T) {
	db, err := oui.Default()
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	if err := db.WriteTSVGz(&gz); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*fake{
		"IEEE 403":     {files: map[string]string{"/proj/oui.tsv.gz": gz.String()}, status: map[string]int{"/oui/oui.csv": 403}},
		"IEEE em HTML": {files: map[string]string{"/oui/oui.csv": "<html>bloqueado</html>", "/proj/oui.tsv.gz": gz.String()}},
		"IEEE pequena": {files: func() map[string]string { m := csvs(1000); m["/proj/oui.tsv.gz"] = gz.String(); return m }()},
	} {
		s := newStore(t, f, t.TempDir())
		res, err := s.Download(context.Background(), "admin")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Info.Origin != OriginProject || res.IEEEError == "" {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	s := newStore(t, &fake{status: map[string]int{"/oui/oui.csv": 500}}, "")
	before := s.Info()
	if _, err := s.Download(context.Background(), "admin"); err == nil {
		t.Fatal("as duas fontes falharam e não deu erro")
	}
	if s.Info() != before {
		t.Fatal("base mudou depois de falhar")
	}
}

func TestImport(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, &fake{}, dir)
	before := s.Info().Prefixes
	// Parcial (só MA-S): soma à base atual.
	res, err := s.Import([]File{{Name: "oui36.csv", Data: []byte(header + "MA-S,0CBBCCDDE,Novo MA-S,Rua\r\n")}}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Merged || res.Info.Prefixes != before+1 || s.Lookup("0c:bb:cc:dd:e1:23") != "Novo MA-S" || res.Info.Origin != OriginFile {
		t.Fatalf("parcial: %+v", res)
	}
	// Inteira (arp-scan): substitui.
	var arp strings.Builder
	arp.WriteString("# ieee-oui.txt\n")
	for i := range 56000 {
		fmt.Fprintf(&arp, "%06X\tFab %d\n", i, i)
	}
	arp.WriteString("70B3D5F\tM\n70B3D5F2A\tS\n")
	res, err = s.Import([]File{{Name: "ieee-oui.txt", Data: []byte(arp.String())}}, "ana")
	if err != nil || res.Merged || res.Info.Prefixes != 56002 {
		t.Fatalf("inteira: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "oui.tsv.gz")); err != nil {
		t.Fatal(err)
	}
	// Lixo é recusado.
	var inv *ErrInvalid
	if _, err := s.Import([]File{{Name: "foto.jpg", Data: []byte("nada")}}, "ana"); !errors.As(err, &inv) {
		t.Fatalf("lixo: %v", err)
	}
	// Base inteira com queda > 2% é recusada.
	var small strings.Builder
	for i := range 41000 {
		fmt.Fprintf(&small, "%06X\tF\n", i)
	}
	small.WriteString("70B3D5F\tM\n70B3D5F2A\tS\n")
	if _, err := s.Import([]File{{Name: "x.txt", Data: []byte(small.String())}}, "ana"); !errors.As(err, &inv) {
		t.Fatalf("queda: %v", err)
	}
}
