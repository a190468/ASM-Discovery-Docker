// Package oui resolve o fabricante pelo prefixo do MAC (registro público da IEEE
// Registration Authority: MA-L/24 bits, MA-M/28 bits e MA-S/36 bits).
//
// Fica no módulo proto porque agente e servidor usam a mesma base: o agente
// resolve o fabricante na varredura e o servidor, que pode ter uma base mais
// nova (Atualizar fabricantes), resolve de novo ao gravar.
//
// A base embutida (data/oui.tsv.gz) é gerada por gen/main.go a partir dos CSVs
// da IEEE (ou do pacote npm oui-data, que os espelha). Ver data/README.md. Os
// arquivos da IEEE (oui.csv, mam.csv, oui36.csv, oui.txt) e o ieee-oui.txt do
// arp-scan também podem ser carregados com Parse.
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
	"sort"
	"strings"
	"sync"
)

//go:embed data/oui.tsv.gz
var embedded []byte

//go:embed data/SOURCE
var embeddedSource string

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
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "\ufeff")
		if strings.HasPrefix(line, "#") {
			continue
		}
		p, org, ok := strings.Cut(line, "\t")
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

// Parse detecta e lê os formatos aceitos: oui.csv/mam.csv/oui36.csv da IEEE
// ("Registry,Assignment,Organization Name,..."), oui.txt da IEEE ("XX-XX-XX
// (hex) Org") e o ieee-oui.txt do arp-scan ou o formato embutido
// ("PREFIXO<TAB>Org", linhas com # são comentário).
func Parse(r io.Reader) (*DB, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(64 << 10)
	head = bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))
	switch {
	case bytes.HasPrefix(head, []byte("Registry,")):
		return parseCSV(br)
	case bytes.Contains(head, []byte("(hex)")):
		return parseTXT(br)
	default:
		return ParseTSV(br)
	}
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

// Faixas da IEEE pelo tamanho do prefixo em hex.
const (
	LenMAL = 6 // MA-L, 24 bits
	LenMAM = 7 // MA-M, 28 bits
	LenMAS = 9 // MA-S, 36 bits
)

// IEEERA é o nome que a IEEE dá aos blocos MA-L subdivididos em MA-M/MA-S.
const IEEERA = "IEEE Registration Authority"

// Stats conta os prefixos por faixa.
type Stats struct {
	Prefixes int `json:"prefixes"`
	MAL      int `json:"ma_l"`
	MAM      int `json:"ma_m"`
	MAS      int `json:"ma_s"`
}

// Stats devolve a contagem por faixa.
func (d *DB) Stats() Stats {
	var s Stats
	if d == nil {
		return s
	}
	for k := range d.m {
		switch len(k) {
		case LenMAL:
			s.MAL++
		case LenMAM:
			s.MAM++
		case LenMAS:
			s.MAS++
		}
	}
	s.Prefixes = len(d.m)
	return s
}

// Complete diz se a base tem as três faixas e pelo menos min prefixos: é o
// que separa uma base inteira (substitui a atual) de um pedaço (soma à atual).
func (s Stats) Complete(min int) bool {
	return s.Prefixes >= min && s.MAL > 0 && s.MAM > 0 && s.MAS > 0
}

// Merge devolve uma base nova com os prefixos de d e, por cima, os de o.
func (d *DB) Merge(o *DB) *DB {
	out := &DB{m: make(map[string]string, d.Len()+o.Len())}
	for _, src := range []*DB{d, o} {
		if src == nil {
			continue
		}
		for k, v := range src.m {
			out.m[k] = v
		}
	}
	return out
}

// Normalize tira os blocos "IEEE Registration Authority": sem um prefixo mais
// longo que case, esse nome só confundiria (mesma regra do gerador).
func (d *DB) Normalize() *DB {
	out := &DB{m: make(map[string]string, d.Len())}
	if d == nil {
		return out
	}
	for k, v := range d.m {
		if v != IEEERA {
			out.m[k] = v
		}
	}
	return out
}

// Validate aplica as regras do workflow oui-update a uma base inteira nova:
// mínimo de prefixos, as três faixas presentes e queda máxima em relação à
// atual (0.02 = 2%). current pode ser nil.
func Validate(next, current *DB, min int, maxDrop float64) error {
	s := next.Stats()
	if s.Prefixes < min {
		return fmt.Errorf("a base nova tem %d prefixos, abaixo do mínimo de %d", s.Prefixes, min)
	}
	for _, f := range []struct {
		n    int
		name string
	}{{s.MAL, "MA-L"}, {s.MAM, "MA-M"}, {s.MAS, "MA-S"}} {
		if f.n == 0 {
			return fmt.Errorf("a base nova não tem a faixa %s", f.name)
		}
	}
	if cur := current.Len(); cur > 0 {
		if drop := float64(cur-s.Prefixes) / float64(cur); drop > maxDrop {
			return fmt.Errorf("a base nova tem %d prefixos contra %d da atual (queda de %.1f%%, limite %.1f%%)",
				s.Prefixes, cur, drop*100, maxDrop*100)
		}
	}
	return nil
}

// WriteTSVGz grava a base no formato embutido (ordenado, gzip).
func (d *DB) WriteTSVGz(w io.Writer) error {
	keys := make([]string, 0, d.Len())
	if d != nil {
		for k := range d.m {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(zw)
	for _, k := range keys {
		if _, err := fmt.Fprintf(bw, "%s\t%s\n", k, d.m[k]); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return zw.Close()
}

// ParseTSVGz lê o formato embutido comprimido (oui.tsv.gz).
func ParseTSVGz(r io.Reader) (*DB, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("oui.tsv.gz: %w", err)
	}
	return ParseTSV(zr)
}

// EmbeddedInfo é o conteúdo de data/SOURCE da base embutida (fonte e data).
type EmbeddedInfo struct {
	Source      string
	GeneratedAt string // AAAA-MM-DD
}

// Embedded devolve a fonte e a data da base embutida.
func Embedded() EmbeddedInfo {
	var e EmbeddedInfo
	for _, line := range strings.Split(embeddedSource, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "source":
			e.Source = strings.TrimSpace(v)
		case "generated_at":
			e.GeneratedAt = strings.TrimSpace(v)
		}
	}
	return e
}

// LookupString é o Lookup para um MAC em texto ("aa:bb:cc:dd:ee:ff").
func (d *DB) LookupString(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil {
		return ""
	}
	return d.Lookup(hw)
}
