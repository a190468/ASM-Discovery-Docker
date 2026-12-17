// Package oui resolve o fabricante pelo prefixo do MAC (registro público da IEEE
// Registration Authority: MA-L/24 bits, MA-M/28 bits e MA-S/36 bits).
//
// A base embutida (data/oui.tsv.gz) é gerada por gen/main.go a partir do pacote
// npm oui-data (BSD-2-Clause), que espelha os CSVs da IEEE. Ver data/README.md.
// O arquivo oficial da IEEE (oui.txt ou oui.csv) também pode ser carregado com
// Parse, para atualizar a base sem nova versão do agente.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

//go:embed data/oui.tsv.gz
var embedded []byte

// DB é uma base de prefixos. O valor zero é uma base vazia; é seguro para leitura
// concorrente depois de montada.
type DB struct {
	// chaves: prefixo em hex maiúsculo com 6, 7 ou 9 dígitos.
	m map[string]string
}

var (
	defaultOnce sync.Once
	defaultDB   *DB
	errDefault  error
)

// Default devolve a base embutida, carregada uma vez.
func Default() (*DB, error) {
	defaultOnce.Do(func() {
		zr, err := gzip.NewReader(bytes.NewReader(embedded))
		if err != nil {
			errDefault = fmt.Errorf("base OUI embutida: %w", err)
			return
		}
		defaultDB, errDefault = ParseTSV(zr)
	})
	return defaultDB, errDefault
}

// Len é o número de prefixos.
func (d *DB) Len() int {
	if d == nil {
		return 0
	}
	return len(d.m)
}

// Lookup devolve o fabricante do prefixo mais longo (36, 28 e depois 24 bits).
// MAC com bit LAA ligado não tem fabricante: o prefixo é aleatório, e qualquer
// casamento seria coincidência.
func (d *DB) Lookup(hw net.HardwareAddr) string {
	if d == nil || len(hw) < 6 || hw[0]&0x02 != 0 {
		return ""
	}
	h := strings.ToUpper(fmt.Sprintf("%x", []byte(hw[:5])))
	for _, n := range []int{9, 7, 6} {
		if v, ok := d.m[h[:n]]; ok {
			return v
		}
	}
	return ""
}

func (d *DB) add(prefix, org string) {
	prefix = strings.ToUpper(strings.NewReplacer("-", "", ":", "", ".", "").Replace(strings.TrimSpace(prefix)))
	org = strings.Join(strings.Fields(org), " ")
	if org == "" {
		return
	}
	switch len(prefix) {
	case 6, 7, 9:
	default:
		return
	}
	for _, c := range prefix {
		if !strings.ContainsRune("0123456789ABCDEF", c) {
			return
		}
	}
	if d.m == nil {
		d.m = map[string]string{}
	}
	d.m[prefix] = org
}

// ParseTSV lê o formato embutido: "PREFIXO\tFabricante" por linha.
func ParseTSV(r io.Reader) (*DB, error) {
	d := &DB{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		p, org, ok := strings.Cut(sc.Text(), "\t")
		if ok {
			d.add(p, org)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if d.Len() == 0 {
		return nil, errors.New("base OUI vazia")
	}
	return d, nil
}

// Parse detecta e lê os formatos publicados pela IEEE: oui.csv/mam.csv/oui36.csv
// ("Registry,Assignment,Organization Name,...") ou oui.txt ("XX-XX-XX   (hex)   Org").
func Parse(r io.Reader) (*DB, error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(64)
	if bytes.HasPrefix(bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")), []byte("Registry,")) {
		return parseCSV(br)
	}
	return parseTXT(br)
}

func parseCSV(r io.Reader) (*DB, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	d := &DB{}
	first := true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("oui.csv: %w", err)
		}
		if first {
			first = false
			continue // cabeçalho
		}
		if len(rec) >= 3 {
			d.add(rec[1], rec[2])
		}
	}
	if d.Len() == 0 {
		return nil, errors.New("oui.csv sem prefixos")
	}
	return d, nil
}

// parseTXT lê as linhas "(hex)" do oui.txt. Só traz MA-L (24 bits): o oui.txt
// não lista as faixas MA-M/MA-S.
func parseTXT(r io.Reader) (*DB, error) {
	d := &DB{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, "(hex)")
		if i < 0 {
			continue
		}
		d.add(line[:i], line[i+len("(hex)"):])
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if d.Len() == 0 {
		return nil, errors.New("oui.txt sem prefixos")
	}
	return d, nil
}
