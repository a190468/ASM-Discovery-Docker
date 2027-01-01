package fwvuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
)

const (
	// KEVURL é o feed oficial da CISA; KEVMirrorURL, o espelho oficial no GitHub.
	KEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	KEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	// kevKey: o catálogo fica no mesmo cache do NVD (tabela nvd_cache).
	kevKey = "kev:catalog"
	// KEVFresh: baixa de novo depois de 1 dia. A purga do cache do NVD apaga
	// com 7 dias; até lá a cópia velha serve se o download falhar.
	KEVFresh   = 24 * time.Hour
	kevStale   = 7 * 24 * time.Hour
	kevTimeout = 60 * time.Second
	kevMaxBody = 32 << 20
)

// KEVEntry é uma linha do catálogo KEV.
type KEVEntry struct {
	CVEID       string `json:"cveID"`
	Vendor      string `json:"vendorProject"`
	Product     string `json:"product"`
	Name        string `json:"vulnerabilityName"`
	DateAdded   string `json:"dateAdded"`
	DueDate     string `json:"dueDate"`
	Action      string `json:"requiredAction"`
	Ransomware  string `json:"knownRansomwareCampaignUse"`
	Description string `json:"shortDescription"`
}

type kevFile struct {
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// KEVInfo resume o catálogo guardado.
type KEVInfo struct {
	Version   string `json:"version,omitempty"`
	FetchedAt string `json:"fetched_at,omitempty"`
	Count     int    `json:"count"`
	// Fresh: baixado há menos de 1 dia (não precisa baixar de novo).
	Fresh bool `json:"fresh"`
}

// KEV guarda o catálogo em memória e no cache do banco.
type KEV struct {
	nvd  *ai.NVD
	urls []string
	hc   *http.Client

	mu      sync.RWMutex
	byID    map[string]KEVEntry
	all     []KEVEntry
	version string
	at      time.Time
	loaded  bool
	dl      sync.Mutex // um download por vez
}

// NewKEV cria o catálogo. urls vazio = feed da CISA e espelho no GitHub.
func NewKEV(nvd *ai.NVD, urls []string, hc *http.Client) *KEV {
	if len(urls) == 0 {
		urls = []string{KEVURL, KEVMirrorURL}
	}
	if hc == nil {
		hc = &http.Client{Timeout: kevTimeout}
	}
	return &KEV{nvd: nvd, urls: urls, hc: hc}
}

func (k *KEV) parse(b []byte, at time.Time) error {
	var f kevFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	if len(f.Vulnerabilities) == 0 {
		return errors.New("catálogo KEV vazio")
	}
	by := make(map[string]KEVEntry, len(f.Vulnerabilities))
	for _, v := range f.Vulnerabilities {
		v.CVEID = strings.ToUpper(strings.TrimSpace(v.CVEID))
		by[v.CVEID] = v
	}
	k.mu.Lock()
	k.byID, k.all, k.version, k.at, k.loaded = by, f.Vulnerabilities, f.CatalogVersion, at, true
	k.mu.Unlock()
	return nil
}

// Load lê do banco o catálogo guardado (até 7 dias), sem ir à internet.
func (k *KEV) Load(ctx context.Context) {
	k.mu.RLock()
	loaded := k.loaded
	k.mu.RUnlock()
	if loaded {
		return
	}
	if b, at, ok := k.nvd.Cached(ctx, kevKey, kevStale); ok {
		_ = k.parse(b, at)
	}
}

// Info resume o que está guardado.
func (k *KEV) Info(ctx context.Context) KEVInfo {
	k.Load(ctx)
	k.mu.RLock()
	defer k.mu.RUnlock()
	if !k.loaded {
		return KEVInfo{}
	}
	return KEVInfo{Version: k.version, FetchedAt: k.at.UTC().Format(time.RFC3339), Count: len(k.byID),
		Fresh: k.nvd.Now().Sub(k.at) < KEVFresh}
}

// Hosts diz de onde o catálogo é baixado (o segundo é reserva).
func (k *KEV) Hosts() []string {
	out := []string{}
	for _, u := range k.urls {
		out = append(out, host(u))
	}
	return out
}

// Refresh baixa o catálogo se o guardado tiver mais de 1 dia. Se o download
// falhar e houver cópia de até 7 dias, segue com ela e devolve o erro como aviso.
func (k *KEV) Refresh(ctx context.Context) (downloaded bool, err error) {
	k.dl.Lock()
	defer k.dl.Unlock()
	if k.Info(ctx).Fresh {
		return false, nil
	}
	var errs []string
	for _, u := range k.urls {
		b, err := k.get(ctx, u)
		if err == nil {
			now := k.nvd.Now()
			if err = k.parse(b, now); err == nil {
				return true, k.nvd.Put(ctx, kevKey, b)
			}
		}
		errs = append(errs, fmt.Sprintf("%s: %v", host(u), err))
	}
	return false, errors.New(strings.Join(errs, "; "))
}

func host(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	return u
}

func (k *KEV) get(ctx context.Context, u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, kevTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ASM-Discovery")
	resp, err := k.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, kevMaxBody))
}

// Entry devolve a linha da CVE no catálogo guardado.
func (k *KEV) Entry(id string) (KEVEntry, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	e, ok := k.byID[strings.ToUpper(strings.TrimSpace(id))]
	return e, ok
}

// Added devolve a data de entrada da CVE no KEV ("" = não está). Lê só o
// que está guardado: nunca vai à internet.
func (k *KEV) Added(id string) string {
	k.Load(context.Background())
	e, ok := k.Entry(id)
	if !ok {
		return ""
	}
	return e.DateAdded
}

// ByProduct: linhas do KEV do mesmo fabricante cujo produto cita o modelo
// (ex.: produto "Archer C5 and C7" para o modelo "Archer C7"). Pega falhas
// que o NVD ainda não ligou ao produto.
func (k *KEV) ByProduct(vendor string, models []string) []KEVEntry {
	nv := norm(vendor)
	if nv == "" {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	var out []KEVEntry
	for _, e := range k.all {
		if !vendorMatches(nv, norm(e.Vendor)) {
			continue
		}
		for _, m := range models {
			if len(norm(m)) >= 4 && containsModel(e.Product, m) {
				e.CVEID = strings.ToUpper(e.CVEID)
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// containsModel: o modelo aparece como palavra(s) inteira(s) no produto
// ("Archer C7" em "Archer C5 and C7" não, em "Archer C7 Routers" sim). Evita
// "C6" bater em "C64".
func containsModel(product, model string) bool {
	words := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9')
		})
	}
	p, m := words(product), words(model)
	if len(m) == 0 {
		return false
	}
	jm := strings.Join(m, "")
	for i := range p {
		acc := ""
		for j := i; j < len(p) && len(acc) < len(jm); j++ {
			acc += p[j]
			if acc == jm {
				return true
			}
		}
	}
	return false
}

// vendorAliases: nome do fabricante no UPnP → nome no CPE/KEV.
var vendorAliases = map[string]string{"asustek": "asus", "asustekcomputer": "asus", "dlinksystems": "dlink",
	"tplinktechnologies": "tplink", "ubiquitinetworks": "ui", "ubiquiti": "ui", "xiaomi": "mi", "avmgmbh": "avm",
	"zyxelcommunications": "zyxel", "huaweitechnologies": "huawei", "linksyssystems": "linksys", "belkininternational": "belkin"}

func vendorMatches(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if x, ok := vendorAliases[a]; ok {
		a = x
	}
	if x, ok := vendorAliases[b]; ok {
		b = x
	}
	return a == b || strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}
