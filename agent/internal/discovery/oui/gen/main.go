//go:build ignore

// Gera data/oui.tsv.gz a partir do index.json do pacote npm oui-data
// (https://github.com/silverwind/oui-data, BSD-2-Clause), que espelha os CSVs
// MA-L, MA-M e MA-S da IEEE Registration Authority.
//
//	npm pack oui-data && tar xzf oui-data-*.tgz
//	go run ./internal/discovery/oui/gen/main.go -in package/index.json -version 2.1.81
//
// (rodar a partir de agent/). Também aceita os CSVs da IEEE direto:
//
//	go run ./internal/discovery/oui/gen/main.go -csv oui.csv,mam.csv,oui36.csv -version ieee-AAAA-MM-DD
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
)

func main() {
	in := flag.String("in", "", "index.json do oui-data")
	csvs := flag.String("csv", "", "CSVs da IEEE separados por vírgula")
	out := flag.String("out", "internal/discovery/oui/data/oui.tsv.gz", "arquivo de saída")
	version := flag.String("version", "", "versão da fonte, registrada em data/SOURCE")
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
			f, err := os.Open(path)
			if err != nil {
				log.Fatal(err)
			}
			r := csv.NewReader(f)
			r.FieldsPerRecord = -1
			recs, err := r.ReadAll()
			_ = f.Close()
			if err != nil {
				log.Fatal(err)
			}
			for _, rec := range recs[1:] {
				if len(rec) >= 3 {
					m[strings.ToUpper(rec[1])] = rec[2]
				}
			}
		}
	default:
		log.Fatal("informe -in ou -csv")
	}

	keys := make([]string, 0, len(m))
	for k, v := range m {
		v = strings.Join(strings.Fields(v), " ")
		// Blocos MA-L subdivididos em MA-M/MA-S aparecem como da própria IEEE;
		// sem um casamento mais longo, "IEEE Registration Authority" só confundiria.
		if v == "" || v == "IEEE Registration Authority" || strings.ContainsAny(k, "\t\n") {
			continue
		}
		m[k] = v
		keys = append(keys, k)
	}
	sort.Strings(keys)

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
	log.Printf("%d prefixos gravados em %s (%d bytes); fonte %s", len(keys), *out, buf.Len(), *version)
}
