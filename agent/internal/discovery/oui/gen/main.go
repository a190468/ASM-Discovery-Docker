//go:build ignore

// Gera data/oui.tsv.gz (e data/SOURCE) a partir da lista pública da IEEE
// Registration Authority. Duas fontes aceitas:
//
//   - CSVs oficiais da IEEE (preferida; usada pelo workflow .github/workflows/oui-update.yml):
//     go run ./internal/discovery/oui/gen/main.go -csv oui.csv,mam.csv,oui36.csv -source "IEEE ..."
//   - index.json do pacote npm oui-data (BSD-2-Clause), espelho da IEEE, como alternativa:
//     go run ./internal/discovery/oui/gen/main.go -in package/index.json -source "oui-data 2.1.81"
//
// Rodar a partir de agent/. Antes de gravar, valida a base nova: mínimo absoluto de
// prefixos, presença das três faixas (MA-L, MA-M, MA-S) e queda máxima em relação à
// base atual. Se a validação falha, nada é gravado e o processo sai com código 1.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func main() {
	in := flag.String("in", "", "index.json do oui-data")
	csvs := flag.String("csv", "", "CSVs da IEEE separados por vírgula (oui.csv, mam.csv, oui36.csv)")
	out := flag.String("out", "internal/discovery/oui/data/oui.tsv.gz", "arquivo de saída")
	source := flag.String("source", "", "descrição da fonte, registrada em data/SOURCE")
	minPrefixes := flag.Int("min", 40000, "mínimo absoluto de prefixos")
	maxDrop := flag.Float64("max-drop", 0.02, "queda máxima aceita em relação à base atual (0.02 = 2%)")
	flag.Parse()

	m := map[string]string{}
	switch {
	case *in != "":
		raw, err := os.ReadFile(*in)
		if err != nil {
			log.Fatal(err)
		}
		var src map[string]string
		if err := json.Unmarshal(raw, &src); err != nil {
			log.Fatal(err)
		}
		for k, v := range src {
			org, _, _ := strings.Cut(v, "\n") // 1ª linha = organização; o resto é endereço
			m[strings.ToUpper(k)] = org
		}
	case *csvs != "":
		for _, path := range strings.Split(*csvs, ",") {
			if err := readIEEECSV(path, m); err != nil {
				log.Fatalf("%s: %v", path, err)
			}
		}
	default:
		log.Fatal("informe -in ou -csv")
	}

	keys := make([]string, 0, len(m))
	byLen := map[int]int{}
	for k, v := range m {
		v = strings.Join(strings.Fields(v), " ")
		// Blocos MA-L subdivididos em MA-M/MA-S aparecem como da própria IEEE;
		// sem um casamento mais longo, "IEEE Registration Authority" só confundiria.
		if v == "" || v == "IEEE Registration Authority" || !validPrefix(k) {
			continue
		}
		m[k] = v
		keys = append(keys, k)
		byLen[len(k)]++
	}
	sort.Strings(keys)

	// Validação antes de gravar.
	if len(keys) < *minPrefixes {
		log.Fatalf("base nova com %d prefixos, abaixo do mínimo %d", len(keys), *minPrefixes)
	}
	for _, n := range []int{6, 7, 9} {
		if byLen[n] == 0 {
			log.Fatalf("base nova sem prefixos de %d dígitos (faixa MA-L/MA-M/MA-S ausente)", n)
		}
	}
	if cur, err := countExisting(*out); err == nil && cur > 0 {
		if drop := float64(cur-len(keys)) / float64(cur); drop > *maxDrop {
			log.Fatalf("base nova tem %d prefixos contra %d da atual (queda de %.1f%%, limite %.1f%%)",
				len(keys), cur, drop*100, *maxDrop*100)
		}
	}

	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, m[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
	meta := fmt.Sprintf("source: %s\ngenerated_at: %s\nprefixes: %d\nma_l: %d\nma_m: %d\nma_s: %d\n",
		*source, time.Now().UTC().Format("2006-01-02"), len(keys), byLen[6], byLen[7], byLen[9])
	if err := os.WriteFile(filepath.Join(filepath.Dir(*out), "SOURCE"), []byte(meta), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("%d prefixos (MA-L %d, MA-M %d, MA-S %d) gravados em %s (%d bytes)",
		len(keys), byLen[6], byLen[7], byLen[9], *out, buf.Len())
}

func readIEEECSV(path string, m map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !bytes.HasPrefix(raw, []byte("Registry,Assignment,Organization Name")) {
		return fmt.Errorf("cabeçalho inesperado (a IEEE mudou o formato ou devolveu outra página)")
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil {
		return err
	}
	for _, rec := range recs[1:] {
		if len(rec) >= 3 {
			m[strings.ToUpper(strings.TrimSpace(rec[1]))] = rec[2]
		}
	}
	return nil
}

func validPrefix(k string) bool {
	switch len(k) {
	case 6, 7, 9:
	default:
		return false
	}
	for _, c := range k {
		if !strings.ContainsRune("0123456789ABCDEF", c) {
			return false
		}
	}
	return true
}

func countExisting(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return 0, err
	}
	n := 0
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		n++
	}
	return n, sc.Err()
}
