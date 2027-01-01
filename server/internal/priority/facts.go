package priority

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// RecordURL: registros oficiais das CVEs no GitHub do CVE Program. Cada
	// registro traz a avaliação SSVC da CISA (o mesmo dado do Vulnrichment).
	RecordURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
	// EPSSURL: arquivo diário com a nota de todas as CVEs. Baixar o arquivo
	// inteiro não conta a ninguém quais CVEs esta rede tem.
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

	recordFresh   = 7 * 24 * time.Hour
	epssFresh     = 24 * time.Hour
	recordTimeout = 30 * time.Second
	epssTimeout   = 3 * time.Minute
	maxRecord     = 8 << 20
	maxEPSS       = 256 << 20 // descompactado
)

// Facts é uma linha de cve_facts.
type Facts struct {
	RecordAt     string
	Exploitation string
	Automatable  *bool
	Total        *bool
	SSVCAt       string
	CVSS         *float64
	Vector       string
	CVSSSource   string
	KEVAdded     string
	EPSSAt       string
	EPSS         *float64
	EPSSPct      *float64
	EPSSDate     string
}

var cveRE = regexp.MustCompile(`^CVE-(\d{4})-(\d{4,12})$`)

// recordPath: CVE-2024-3400 → /2024/3xxx/CVE-2024-3400.json.
func recordPath(id string) (string, bool) {
	m := cveRE.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	return "/" + m[1] + "/" + m[2][:len(m[2])-3] + "xxx/" + id + ".json", true
}

type cvssData struct {
	BaseScore *float64 `json:"baseScore"`
	Vector    string   `json:"vectorString"`
}

type container struct {
	Provider struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Metrics []struct {
		V40   *cvssData `json:"cvssV4_0"`
		V31   *cvssData `json:"cvssV3_1"`
		V30   *cvssData `json:"cvssV3_0"`
		V20   *cvssData `json:"cvssV2_0"`
		Other *struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		} `json:"other"`
	} `json:"metrics"`
}

// parseRecord lê a avaliação da CISA e a nota CVSS do registro. A nota é a de
// quem emitiu a CVE; sem ela, a de quem completou o registro (CISA).
func parseRecord(body []byte) (Facts, error) {
	var rec struct {
		DataType   string `json:"dataType"`
		Containers struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &rec); err != nil {
		return Facts{}, err
	}
	if rec.DataType != "CVE_RECORD" {
		return Facts{}, errors.New("não é um registro de CVE")
	}
	var f Facts
	for _, c := range append([]container{rec.Containers.CNA}, rec.Containers.ADP...) {
		for _, pick := range []int{31, 40, 30, 20} {
			for _, m := range c.Metrics {
				d := map[int]*cvssData{31: m.V31, 40: m.V40, 30: m.V30, 20: m.V20}[pick]
				if f.CVSS == nil && d != nil && d.BaseScore != nil {
					f.CVSS, f.Vector, f.CVSSSource = d.BaseScore, d.Vector, c.Provider.ShortName
				}
			}
		}
		if c.Provider.ShortName != "CISA-ADP" {
			continue
		}
		for _, m := range c.Metrics {
			if m.Other == nil {
				continue
			}
			switch m.Other.Type {
			case "ssvc":
				f.readSSVC(m.Other.Content)
			case "kev":
				var k struct {
					DateAdded string `json:"dateAdded"`
				}
				if json.Unmarshal(m.Other.Content, &k) == nil {
					f.KEVAdded = k.DateAdded
				}
			}
		}
	}
	return f, nil
}

func (f *Facts) readSSVC(raw json.RawMessage) {
	var s struct {
		Timestamp string              `json:"timestamp"`
		Options   []map[string]string `json:"options"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return
	}
	f.SSVCAt = s.Timestamp
	yes := func(b bool) *bool { return &b }
	for _, o := range s.Options {
		for k, v := range o {
			switch strings.ToLower(k) + "=" + strings.ToLower(v) {
			case "exploitation=none":
				f.Exploitation = ExploitNone
			case "exploitation=poc", "exploitation=public poc":
				f.Exploitation = ExploitPoC
			case "exploitation=active":
				f.Exploitation = ExploitActive
			case "automatable=yes":
				f.Automatable = yes(true)
			case "automatable=no":
				f.Automatable = yes(false)
			case "technical impact=total":
				f.Total = yes(true)
			case "technical impact=partial":
				f.Total = yes(false)
			}
		}
	}
}

func (s *Service) open(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ASM-Discovery")
	return s.o.Client.Do(req)
}

// fetchRecord busca o registro da CVE. found=false: a CVE não está lá.
func (s *Service) fetchRecord(ctx context.Context, id string) (f Facts, found bool, err error) {
	p, ok := recordPath(id)
	if !ok {
		return f, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	resp, err := s.open(ctx, s.o.RecordURL+p)
	if err != nil {
		return f, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return f, false, nil
	default:
		return f, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRecord))
	if err != nil {
		return f, false, err
	}
	f, err = parseRecord(body)
	return f, err == nil, err
}

type epssRow struct{ score, pct float64 }

// parseEPSS lê o CSV (1ª linha "#model_version:…,score_date:…", depois
// cve,epss,percentile) e fica só com as CVEs de want.
func parseEPSS(r io.Reader, want map[string]bool) (rows map[string]epssRow, date string, err error) {
	rows = map[string]epssRow{}
	sc := bufio.NewScanner(r)
	lines := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			if _, d, ok := strings.Cut(line, "score_date:"); ok && len(d) >= 10 {
				date = d[:10]
			}
			continue
		}
		p := strings.Split(line, ",")
		if len(p) < 3 || !strings.HasPrefix(p[0], "CVE-") {
			continue
		}
		lines++
		if !want[p[0]] {
			continue
		}
		score, e1 := strconv.ParseFloat(p[1], 64)
		pct, e2 := strconv.ParseFloat(p[2], 64)
		if e1 != nil || e2 != nil || !(score >= 0 && score <= 1) || !(pct >= 0 && pct <= 1) {
			return nil, "", fmt.Errorf("linha ilegível: %q", line)
		}
		rows[p[0]] = epssRow{score, pct}
	}
	if err := sc.Err(); err != nil {
		return nil, "", err
	}
	if lines == 0 || date == "" {
		return nil, "", errors.New("arquivo do EPSS vazio ou em formato desconhecido")
	}
	return rows, date, nil
}

func (s *Service) fetchEPSS(ctx context.Context, want map[string]bool) (map[string]epssRow, string, error) {
	ctx, cancel := context.WithTimeout(ctx, epssTimeout)
	defer cancel()
	resp, err := s.open(ctx, s.o.EPSSURL)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, "", err
	}
	return parseEPSS(io.LimitReader(gz, maxEPSS), want)
}

func (s *Service) loadFacts(ctx context.Context) (map[string]Facts, error) {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT cve_id, COALESCE(record_at,''), COALESCE(exploitation,''), automatable,
		technical_impact, COALESCE(ssvc_at,''), cvss_score, COALESCE(cvss_vector,''), COALESCE(cvss_source,''), COALESCE(kev_added,''),
		COALESCE(epss_at,''), epss, epss_percentile, COALESCE(epss_date,'') FROM cve_facts`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]Facts{}
	for rows.Next() {
		var id string
		var f Facts
		var tech sql.NullString
		if err := rows.Scan(&id, &f.RecordAt, &f.Exploitation, &f.Automatable, &tech, &f.SSVCAt, &f.CVSS, &f.Vector, &f.CVSSSource,
			&f.KEVAdded, &f.EPSSAt, &f.EPSS, &f.EPSSPct, &f.EPSSDate); err != nil {
			return nil, err
		}
		if tech.Valid {
			b := tech.String == "total"
			f.Total = &b
		}
		out[id] = f
	}
	return out, rows.Err()
}

func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Service) saveRecord(ctx context.Context, id string, f Facts, found bool) error {
	var tech any
	if f.Total != nil {
		tech = "partial"
		if *f.Total {
			tech = "total"
		}
	}
	_, err := s.o.DB.ExecContext(ctx, `INSERT INTO cve_facts (cve_id, record_at, record_found, exploitation, automatable, technical_impact,
		ssvc_at, cvss_score, cvss_vector, cvss_source, kev_added) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cve_id) DO UPDATE SET record_at = excluded.record_at, record_found = excluded.record_found,
		exploitation = excluded.exploitation, automatable = excluded.automatable, technical_impact = excluded.technical_impact,
		ssvc_at = excluded.ssvc_at, cvss_score = excluded.cvss_score, cvss_vector = excluded.cvss_vector,
		cvss_source = excluded.cvss_source, kev_added = excluded.kev_added`,
		id, s.nowStr(), found, null(f.Exploitation), f.Automatable, tech, null(f.SSVCAt), f.CVSS, null(f.Vector), null(f.CVSSSource),
		null(f.KEVAdded))
	return err
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Host
}
