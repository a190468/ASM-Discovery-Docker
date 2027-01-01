package fwvuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
)

// Estados do resultado (a tela escolhe a cor e o texto).
const (
	StateNoModel     = "no_model"     // não há modelo para procurar
	StateNotInNVD    = "not_in_nvd"   // o modelo não está no NVD nem no KEV
	StateAffectedKEV = "affected_kev" // a versão cai numa falha do KEV (vermelho)
	StateAffected    = "affected"     // a versão cai numa falha conhecida (laranja)
	StateModelKEV    = "model_kev"    // sem versão; o modelo tem falha do KEV (laranja)
	StateModelCVEs   = "model_cves"   // sem versão; o modelo tem falhas (cinza)
	StateUnknownKEV  = "unknown_kev"  // versão sem faixa no NVD para falha do KEV (laranja)
	StateUnknown     = "unknown"      // versão sem faixa no NVD para algumas falhas (cinza)
	StateClean       = "clean"        // nenhuma falha conhecida para a versão (verde, com ressalva)
	StateNone        = "none"         // o modelo está no NVD sem nenhuma falha
	StateError       = "error"        // o NVD não respondeu
)

// Situação de cada CVE em relação à versão.
const (
	CVEAffected    = "affected"
	CVENotAffected = "not_affected"
	CVEUnknown     = "unknown"
)

const (
	maxProducts = 3
	maxStored   = 60
)

// Input é o que se sabe do roteador.
type Input struct {
	Vendor  string // fabricante (UPnP ou digitado)
	Models  []string
	Version string // versão do firmware digitada pelo técnico
}

// CVE é uma falha do modelo, com a situação da versão.
type CVE struct {
	ID         string  `json:"id"`
	CVSS       float64 `json:"cvss"`             // -1 = sem nota
	Vector     string  `json:"vector,omitempty"` // vetor CVSS da mesma nota
	Severity   string  `json:"severity,omitempty"`
	Published  string  `json:"published,omitempty"`
	Desc       string  `json:"desc,omitempty"`
	Status     string  `json:"status"`
	Why        string  `json:"why,omitempty"`   // "1.0.2 < 1.3.6" (pt e en iguais: só números e sinais)
	Fixed      string  `json:"fixed,omitempty"` // primeira versão corrigida, quando o NVD diz
	KEVAdded   string  `json:"kev_added,omitempty"`
	KEVDue     string  `json:"kev_due,omitempty"`
	Ransomware bool    `json:"ransomware,omitempty"`
	// FromKEV: veio só do catálogo KEV (o NVD não liga ao produto).
	FromKEV bool `json:"from_kev,omitempty"`
}

// Counts conta as CVEs do modelo.
type Counts struct {
	Total       int `json:"total"`
	Affected    int `json:"affected"`
	NotAffected int `json:"not_affected"`
	Unknown     int `json:"unknown"`
	KEV         int `json:"kev"`
	KEVAffected int `json:"kev_affected"`
	KEVUnknown  int `json:"kev_unknown"`
}

// Result é o cruzamento guardado para a tela.
type Result struct {
	CheckedAt string   `json:"checked_at"`
	Vendor    string   `json:"vendor,omitempty"`
	Models    []string `json:"models"`
	Version   string   `json:"version,omitempty"`
	// VersionOK: a versão tem números que dá para comparar.
	VersionOK bool     `json:"version_ok"`
	State     string   `json:"state"`
	Products  []string `json:"products"`
	CVEs      []CVE    `json:"cves"`
	Counts    Counts   `json:"counts"`
	Notes     []string `json:"notes"`
	KEV       KEVInfo  `json:"kev"`
}

// Lookup faz as consultas ao NVD e ao KEV.
type Lookup struct {
	NVD *ai.NVD
	KEV *KEV
}

// --- respostas do NVD ---

type cpeResponse struct {
	Products []struct {
		CPE struct {
			Deprecated bool   `json:"deprecated"`
			Name       string `json:"cpeName"`
		} `json:"cpe"`
	} `json:"products"`
}

type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type cveResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID             string `json:"id"`
			VulnStatus     string `json:"vulnStatus"`
			Published      string `json:"published"`
			CISAExploitAdd string `json:"cisaExploitAdd"`
			CISAActionDue  string `json:"cisaActionDue"`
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
			Configurations []struct {
				Nodes []struct {
					CPEMatch []cpeMatch `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// cpeParts: "cpe:2.3:o:tp-link:archer_c6_firmware:1.0:..." → parte, fabricante, produto, versão.
func cpeParts(c string) (part, vendor, product, version string, ok bool) {
	f := strings.Split(c, ":")
	if len(f) < 6 || f[0] != "cpe" {
		return "", "", "", "", false
	}
	return f[2], f[3], f[4], f[5], true
}

// productKey: "o:tp-link:archer_c6_firmware".
func productKey(part, vendor, product string) string { return part + ":" + vendor + ":" + product }

// modelMatches: o produto do CPE é o modelo (com ou sem "_firmware").
func modelMatches(product string, models []string) bool {
	p := norm(strings.TrimSuffix(product, "_firmware"))
	for _, m := range models {
		if nm := norm(m); nm != "" && p == nm {
			return true
		}
	}
	return false
}

// Run faz o cruzamento. wait é chamado quando a fila do NVD faz esperar.
func (l *Lookup) Run(ctx context.Context, in Input, now time.Time, wait func()) Result {
	res := Result{CheckedAt: now.UTC().Format(time.RFC3339), Vendor: in.Vendor, Models: in.Models, Version: strings.TrimSpace(in.Version),
		Products: []string{}, CVEs: []CVE{}, Notes: []string{}}
	ver := ParseVersion(res.Version)
	res.VersionOK = ver != nil
	if res.Version != "" && ver == nil {
		res.Notes = append(res.Notes, "version_unparsed")
	}
	if _, err := l.KEV.Refresh(ctx); err != nil {
		res.Notes = append(res.Notes, "kev_failed: "+err.Error())
	}
	res.KEV = l.KEV.Info(ctx)
	if len(in.Models) == 0 {
		res.State = StateNoModel
		return res
	}

	// 1. Produto no NVD (CPE): busca pelo nome do modelo e fica com o que é
	// exatamente o modelo, preferindo o mesmo fabricante.
	type prod struct {
		key, part, vendor, product string
		sameVendor                 bool
	}
	seen := map[string]bool{}
	var prods []prod
	nvdFailed := false
	for _, m := range in.Models {
		q := strings.ToLower(strings.TrimSpace(m))
		body, _, err := l.NVD.Fetch(ctx, "cpe:"+q, "/rest/json/cpes/2.0?resultsPerPage=1000&keywordSearch="+url.QueryEscape(q), wait)
		if ctx.Err() != nil {
			return res
		}
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("nvd_failed: %s (%v)", q, err))
			nvdFailed = true
			continue
		}
		var cr cpeResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			res.Notes = append(res.Notes, "nvd_failed: "+q)
			nvdFailed = true
			continue
		}
		for _, p := range cr.Products {
			part, vendor, product, _, ok := cpeParts(p.CPE.Name)
			if !ok || (part != "o" && part != "h") || !modelMatches(product, in.Models) {
				continue
			}
			k := productKey(part, vendor, product)
			if seen[k] {
				continue
			}
			seen[k] = true
			prods = append(prods, prod{key: k, part: part, vendor: vendor, product: product,
				sameVendor: vendorMatches(norm(vendorWord(in.Vendor)), norm(vendor))})
		}
	}
	// Firmware antes de hardware; mesmo fabricante antes dos outros.
	sort.SliceStable(prods, func(i, j int) bool {
		if prods[i].sameVendor != prods[j].sameVendor {
			return prods[i].sameVendor
		}
		return prods[i].part == "o" && prods[j].part != "o"
	})
	if len(prods) > 0 && prods[0].sameVendor {
		kept := prods[:0]
		for _, p := range prods {
			if p.sameVendor {
				kept = append(kept, p)
			}
		}
		prods = kept
	} else if len(prods) > 0 && in.Vendor != "" {
		res.Notes = append(res.Notes, "other_vendor")
	}
	if len(prods) > maxProducts {
		prods = prods[:maxProducts]
	}
	ourProducts := map[string]bool{}
	for _, p := range prods {
		ourProducts[p.vendor+":"+p.product] = true
		res.Products = append(res.Products, "cpe:2.3:"+p.key)
	}

	// 2. Falhas de cada produto, com as faixas de versão.
	byID := map[string]*CVE{}
	var order []string
	for _, p := range prods {
		vms := "cpe:2.3:" + p.key
		body, _, err := l.NVD.Fetch(ctx, "cves-cpe:"+vms, "/rest/json/cves/2.0?noRejected&resultsPerPage=2000&virtualMatchString="+url.QueryEscape(vms), wait)
		if ctx.Err() != nil {
			return res
		}
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("nvd_failed: %s (%v)", vms, err))
			nvdFailed = true
			continue
		}
		var cr cveResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			res.Notes = append(res.Notes, "nvd_failed: "+vms)
			nvdFailed = true
			continue
		}
		if cr.TotalResults > len(cr.Vulnerabilities) {
			res.Notes = append(res.Notes, fmt.Sprintf("nvd_truncated: %d/%d", len(cr.Vulnerabilities), cr.TotalResults))
		}
		for _, v := range cr.Vulnerabilities {
			c := v.CVE
			id := strings.ToUpper(strings.TrimSpace(c.ID))
			if id == "" || c.VulnStatus == "Rejected" {
				continue
			}
			var matches []cpeMatch
			for _, cfg := range c.Configurations {
				for _, n := range cfg.Nodes {
					for _, m := range n.CPEMatch {
						// Só o firmware ("o") tem versão de firmware; a versão do
						// hardware ("h") é a revisão da placa. Só hardware = sem como saber.
						part, vendor, product, _, ok := cpeParts(m.Criteria)
						if ok && part == "o" && m.Vulnerable && ourProducts[vendor+":"+product] {
							matches = append(matches, m)
						}
					}
				}
			}
			st, why, fixed := judge(matches, ver)
			if old := byID[id]; old != nil {
				// Mesmo CVE por outro produto (firmware e hardware): fica o mais forte.
				if rank(st) > rank(old.Status) {
					old.Status, old.Why, old.Fixed = st, why, fixed
				}
				continue
			}
			cv := &CVE{ID: id, CVSS: -1, Published: date(c.Published), Status: st, Why: why, Fixed: fixed,
				KEVAdded: c.CISAExploitAdd, KEVDue: c.CISAActionDue}
			for _, d := range c.Descriptions {
				if d.Lang == "en" {
					cv.Desc = oneLine(d.Value, 300)
				}
			}
			for _, k := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
				if ms := c.Metrics[k]; len(ms) > 0 {
					if ms[0].CVSSData.BaseScore != nil {
						cv.CVSS, cv.Vector = *ms[0].CVSSData.BaseScore, ms[0].CVSSData.Vector
					}
					cv.Severity = ms[0].CVSSData.BaseSeverity
					if cv.Severity == "" {
						cv.Severity = ms[0].BaseSeverity
					}
					break
				}
			}
			byID[id] = cv
			order = append(order, id)
		}
	}

	// 3. KEV: completa o que o NVD não traz e acrescenta as falhas do
	// catálogo que citam o modelo e o NVD ainda não ligou ao produto.
	for _, id := range order {
		cv := byID[id]
		if e, ok := l.KEV.Entry(id); ok {
			if cv.KEVAdded == "" {
				cv.KEVAdded = e.DateAdded
			}
			if cv.KEVDue == "" {
				cv.KEVDue = e.DueDate
			}
			cv.Ransomware = strings.EqualFold(e.Ransomware, "Known")
		}
	}
	vendorForKEV := vendorWord(in.Vendor)
	if vendorForKEV == "" && len(prods) > 0 {
		vendorForKEV = prods[0].vendor
	}
	for _, e := range l.KEV.ByProduct(vendorForKEV, in.Models) {
		if byID[e.CVEID] != nil {
			continue
		}
		cv := &CVE{ID: e.CVEID, CVSS: -1, Status: CVEUnknown, KEVAdded: e.DateAdded, KEVDue: e.DueDate,
			Ransomware: strings.EqualFold(e.Ransomware, "Known"), FromKEV: true, Desc: oneLine(e.Description, 300)}
		byID[e.CVEID] = cv
		order = append(order, e.CVEID)
	}

	all := make([]CVE, 0, len(order))
	for _, id := range order {
		cv := *byID[id]
		all = append(all, cv)
		res.Counts.Total++
		switch cv.Status {
		case CVEAffected:
			res.Counts.Affected++
		case CVENotAffected:
			res.Counts.NotAffected++
		default:
			res.Counts.Unknown++
		}
		if cv.KEVAdded != "" {
			res.Counts.KEV++
			switch cv.Status {
			case CVEAffected:
				res.Counts.KEVAffected++
			case CVEUnknown:
				res.Counts.KEVUnknown++
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if rank(a.Status) != rank(b.Status) {
			return rank(a.Status) > rank(b.Status)
		}
		if (a.KEVAdded != "") != (b.KEVAdded != "") {
			return a.KEVAdded != ""
		}
		return a.CVSS > b.CVSS
	})
	if len(all) > maxStored {
		all = all[:maxStored]
	}
	res.CVEs = all
	res.State = state(res, len(prods) > 0, nvdFailed)
	return res
}

func state(res Result, inNVD, nvdFailed bool) string {
	c := res.Counts
	switch {
	case c.KEVAffected > 0:
		return StateAffectedKEV
	case c.Affected > 0:
		return StateAffected
	case c.Total == 0 && nvdFailed:
		return StateError
	case c.Total == 0 && !inNVD:
		return StateNotInNVD
	case c.Total == 0:
		return StateNone
	case !res.VersionOK && c.KEV > 0:
		return StateModelKEV
	case !res.VersionOK:
		return StateModelCVEs
	case c.KEVUnknown > 0:
		return StateUnknownKEV
	case c.Unknown > 0:
		return StateUnknown
	}
	return StateClean
}

func rank(st string) int {
	switch st {
	case CVEAffected:
		return 2
	case CVEUnknown:
		return 1
	}
	return 0
}

// judge decide se a versão cai em alguma das faixas afetadas.
func judge(ms []cpeMatch, ver []int) (status, why, fixed string) {
	if len(ms) == 0 {
		return CVEUnknown, "", ""
	}
	// A primeira versão corrigida que o NVD informa (para o texto).
	for _, m := range ms {
		if m.VersionEndExcluding != "" {
			fixed = m.VersionEndExcluding
			break
		}
	}
	if ver == nil {
		return CVEUnknown, "", fixed
	}
	unknown := false
	var notWhy string
	for _, m := range ms {
		_, _, _, v, _ := cpeParts(m.Criteria)
		if v != "*" && v != "-" && v != "" {
			pv := ParseVersion(v)
			if pv == nil {
				unknown = true
				continue
			}
			if CompareVersions(ver, pv) == 0 {
				return CVEAffected, "= " + v, fixed
			}
			if notWhy == "" {
				notWhy = "≠ " + v
			}
			continue
		}
		in, w, ok := inRange(ver, m)
		if !ok {
			unknown = true
			continue
		}
		if in {
			return CVEAffected, w, fixed
		}
		if notWhy == "" {
			notWhy = w
		}
	}
	if unknown {
		return CVEUnknown, "", fixed
	}
	return CVENotAffected, notWhy, fixed
}

// inRange confere as faixas do cpeMatch. Sem faixa nenhuma = todas as versões.
// ok=false: alguma ponta da faixa não tem número para comparar.
func inRange(ver []int, m cpeMatch) (in bool, why string, ok bool) {
	type bound struct {
		v    string
		test func(c int) bool
		yes  string
		no   string
	}
	bs := []bound{
		{m.VersionStartIncluding, func(c int) bool { return c >= 0 }, "≥ ", "< "},
		{m.VersionStartExcluding, func(c int) bool { return c > 0 }, "> ", "≤ "},
		{m.VersionEndIncluding, func(c int) bool { return c <= 0 }, "≤ ", "> "},
		{m.VersionEndExcluding, func(c int) bool { return c < 0 }, "< ", "≥ "},
	}
	var parts []string
	any := false
	for _, b := range bs {
		if b.v == "" {
			continue
		}
		any = true
		pv := ParseVersion(b.v)
		if pv == nil {
			return false, "", false
		}
		if !b.test(CompareVersions(ver, pv)) {
			return false, b.no + b.v, true
		}
		parts = append(parts, b.yes+b.v)
	}
	if !any {
		return true, "*", true
	}
	return true, strings.Join(parts, " "), true
}

func date(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}

// vendorWord reaproveita a limpeza do Analisar aparelho ("TP-LINK
// TECHNOLOGIES CO.,LTD." → "tp-link").
func vendorWord(v string) string { return ai.VendorWord(v) }
