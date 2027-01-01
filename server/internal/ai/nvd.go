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

// cached devolve a resposta guardada há menos de ttl.
func (n *NVD) cached(ctx context.Context, key string, ttl time.Duration) ([]byte, bool) {
	b, _, ok := n.Cached(ctx, key, ttl)
	return b, ok
}

// Search devolve a resposta do NVD para a busca q. wait é chamado (se não
// nil) quando a busca precisa esperar o intervalo do NVD.
func (n *NVD) Search(ctx context.Context, q string, wait func()) (body []byte, fromCache bool, err error) {
	return n.Fetch(ctx, q, "/rest/json/cves/2.0?noRejected&resultsPerPage=200&keywordSearch="+url.QueryEscape(q), wait)
}

// Fetch busca pathQuery no NVD (ex.: "/rest/json/cpes/2.0?keywordSearch=x"),
// guardando a resposta 7 dias sob key. Usa a mesma fila de 6,5 s do
// Analisar aparelho: o limite do NVD vale para o servidor inteiro.
func (n *NVD) Fetch(ctx context.Context, key, pathQuery string, wait func()) (body []byte, fromCache bool, err error) {
	if b, ok := n.cached(ctx, key, nvdCacheTTL); ok {
		return b, true, nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// Outra análise pode ter buscado o mesmo enquanto esperávamos a fila.
	if b, ok := n.cached(ctx, key, nvdCacheTTL); ok {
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
	ctx, cancel := context.WithTimeout(ctx, nvdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.base+pathQuery, nil)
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
	err = n.Put(ctx, key, b)
	return b, false, err
}

// Put guarda body no cache sob key (também usado pelo catálogo KEV).
func (n *NVD) Put(ctx context.Context, key string, body []byte) error {
	_, err := n.db.ExecContext(ctx, `INSERT INTO nvd_cache (query, fetched_at, body) VALUES (?, ?, ?)
		ON CONFLICT(query) DO UPDATE SET fetched_at = excluded.fetched_at, body = excluded.body`,
		key, n.now().UTC().Format(time.RFC3339), string(body))
	return err
}

// Cached devolve o que está guardado sob key há menos de ttl, e quando foi buscado.
func (n *NVD) Cached(ctx context.Context, key string, ttl time.Duration) ([]byte, time.Time, bool) {
	var at, body string
	if err := n.db.QueryRowContext(ctx, `SELECT fetched_at, body FROM nvd_cache WHERE query = ?`, key).Scan(&at, &body); err != nil {
		return nil, time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil || n.now().Sub(t) > ttl {
		return nil, time.Time{}, false
	}
	return []byte(body), t, true
}

// Now é o relógio do cliente (testes fixam).
func (n *NVD) Now() time.Time { return n.now() }

// PurgeCache apaga respostas vencidas do cache.
func (n *NVD) PurgeCache(ctx context.Context) error {
	_, err := n.db.ExecContext(ctx, `DELETE FROM nvd_cache WHERE fetched_at < ?`, n.now().Add(-nvdCacheTTL).UTC().Format(time.RFC3339))
	return err
}

// Candidate é uma CVE candidata.
type Candidate struct {
	ID        string  `json:"id"`
	Score     float64 `json:"cvss"`             // -1 = sem nota
	Vector    string  `json:"vector,omitempty"` // vetor CVSS da mesma nota
	Severity  string  `json:"severity"`
	Desc      string  `json:"-"`
	Published string  `json:"published"`
	// KEVAdded: data em que a CISA pôs a CVE no catálogo KEV (falha usada
	// por atacantes de verdade). Vazio = não está no KEV.
	KEVAdded string `json:"kev_added,omitempty"`
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID             string `json:"id"`
			VulnStatus     string `json:"vulnStatus"`
			CISAExploitAdd string `json:"cisaExploitAdd"`
			Published      string `json:"published"`
			Descriptions   []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				BaseSeverity string `json:"baseSeverity"`
				CVSSData     struct {
					BaseScore    *float64 `json:"baseScore"`
					Vector       string   `json:"vectorString"`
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
		score, sev, vector := -1.0, "", ""
		for _, k := range metricOrder {
			ms := c.Metrics[k]
			if len(ms) == 0 {
				continue
			}
			if ms[0].CVSSData.BaseScore != nil {
				score, vector = *ms[0].CVSSData.BaseScore, ms[0].CVSSData.Vector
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
		cands = append(cands, Candidate{ID: id, Score: score, Vector: vector, Severity: sev, Desc: oneLine(desc), Published: pub,
			KEVAdded: c.CISAExploitAdd})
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
