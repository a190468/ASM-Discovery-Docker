package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Busca de CVEs candidatas no NVD (AnalysisWindow.NextQuery/ParseNVD da v0.8.5).
const (
	// NVDBaseURL é o endereço público da API 2.0 do NVD.
	NVDBaseURL = "https://services.nvd.nist.gov"
	// nvdGap: sem chave, o NVD aceita 5 buscas a cada 30 s. O original espera
	// 6,5 s entre buscas; aqui o intervalo vale para o servidor inteiro.
	nvdGap = 6500 * time.Millisecond
	// nvdCacheTTL: respostas guardadas 7 dias por busca.
	nvdCacheTTL = 7 * 24 * time.Hour
	nvdTimeout  = 60 * time.Second
	// MaxCandidates: fica com as 30 mais graves.
	MaxCandidates = 30
	nvdMaxBody    = 32 << 20
)

// NVD fala com a API do NVD, com cache no banco e fila global.
type NVD struct {
	db   *sql.DB
	base string
	hc   *http.Client
	now  func() time.Time
	gap  time.Duration

	mu   sync.Mutex // serializa as buscas que vão à rede
	last time.Time
}

// NewNVD cria o cliente. base vazio = NVDBaseURL.
func NewNVD(db *sql.DB, base string, hc *http.Client, now func() time.Time) *NVD {
	if base == "" {
		base = NVDBaseURL
	}
	if hc == nil {
		hc = &http.Client{Timeout: nvdTimeout}
	}
	if now == nil {
		now = time.Now
	}
	return &NVD{db: db, base: strings.TrimRight(base, "/"), hc: hc, now: now, gap: nvdGap}
}

// SetGap troca o intervalo entre buscas (testes).
func (n *NVD) SetGap(d time.Duration) { n.gap = d }

// cached devolve a resposta guardada há menos de 7 dias.
func (n *NVD) cached(ctx context.Context, q string) ([]byte, bool) {
	var at, body string
	err := n.db.QueryRowContext(ctx, `SELECT fetched_at, body FROM nvd_cache WHERE query = ?`, q).Scan(&at, &body)
	if err != nil {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil || n.now().Sub(t) > nvdCacheTTL {
		return nil, false
	}
	return []byte(body), true
}

// Search devolve a resposta do NVD para a busca q. wait é chamado (se não
// nil) quando a busca precisa esperar o intervalo do NVD.
func (n *NVD) Search(ctx context.Context, q string, wait func()) (body []byte, fromCache bool, err error) {
	if b, ok := n.cached(ctx, q); ok {
		return b, true, nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// Outra análise pode ter buscado o mesmo enquanto esperávamos a fila.
	if b, ok := n.cached(ctx, q); ok {
		return b, true, nil
	}
	if d := n.gap - n.now().Sub(n.last); !n.last.IsZero() && d > 0 {
		if wait != nil {
			wait()
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, false, ctx.Err()
		case <-t.C:
		}
	}
	defer func() { n.last = n.now() }()
	u := n.base + "/rest/json/cves/2.0?noRejected&resultsPerPage=200&keywordSearch=" + url.QueryEscape(q)
	ctx, cancel := context.WithTimeout(ctx, nvdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "ASM-Discovery")
	resp, err := n.hc.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, nvdMaxBody))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if !json.Valid(b) {
		return nil, false, errors.New("resposta ilegível")
	}
	_, err = n.db.ExecContext(ctx, `INSERT INTO nvd_cache (query, fetched_at, body) VALUES (?, ?, ?)
		ON CONFLICT(query) DO UPDATE SET fetched_at = excluded.fetched_at, body = excluded.body`,
		q, n.now().UTC().Format(time.RFC3339), string(b))
	return b, false, err
}

// PurgeCache apaga respostas vencidas do cache.
func (n *NVD) PurgeCache(ctx context.Context) error {
	_, err := n.db.ExecContext(ctx, `DELETE FROM nvd_cache WHERE fetched_at < ?`, n.now().Add(-nvdCacheTTL).UTC().Format(time.RFC3339))
	return err
}

// Candidate é uma CVE candidata.
type Candidate struct {
	ID        string  `json:"id"`
	Score     float64 `json:"cvss"` // -1 = sem nota
	Severity  string  `json:"severity"`
	Desc      string  `json:"-"`
	Published string  `json:"published"`
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			VulnStatus   string `json:"vulnStatus"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				BaseSeverity string `json:"baseSeverity"`
				CVSSData     struct {
					BaseScore    *float64 `json:"baseScore"`
					BaseSeverity string   `json:"baseSeverity"`
				} `json:"cvssData"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// metricOrder: a 1ª métrica que existir, nesta ordem (MetricOf do original).
var metricOrder = []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"}

// ParseNVD lê uma resposta do NVD e acrescenta a cands as CVEs ainda não
// vistas (seen). Ignora as rejeitadas; descrição em inglês.
func ParseNVD(body []byte, seen map[string]bool, cands []Candidate) ([]Candidate, int, error) {
	var r nvdResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return cands, 0, err
	}
	for _, v := range r.Vulnerabilities {
		c := v.CVE
		id := strings.ToUpper(strings.TrimSpace(c.ID))
		if id == "" || seen[id] || c.VulnStatus == "Rejected" {
			continue
		}
		desc := ""
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
			}
		}
		score, sev := -1.0, ""
		for _, k := range metricOrder {
			ms := c.Metrics[k]
			if len(ms) == 0 {
				continue
			}
			if ms[0].CVSSData.BaseScore != nil {
				score = *ms[0].CVSSData.BaseScore
			}
			sev = ms[0].CVSSData.BaseSeverity
			if sev == "" {
				sev = ms[0].BaseSeverity
			}
			break
		}
		pub := c.Published
		if len(pub) > 10 {
			pub = pub[:10]
		}
		seen[id] = true
		cands = append(cands, Candidate{ID: id, Score: score, Severity: sev, Desc: oneLine(desc), Published: pub})
	}
	return cands, r.TotalResults, nil
}

// TopCandidates ordena da mais grave para a menos grave e fica com as 30
// primeiras. Empate mantém a ordem de chegada.
func TopCandidates(c []Candidate) []Candidate {
	sort.SliceStable(c, func(i, j int) bool { return c[i].Score > c[j].Score })
	if len(c) > MaxCandidates {
		c = c[:MaxCandidates]
	}
	return c
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", " ")
}
