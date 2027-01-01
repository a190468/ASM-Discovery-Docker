package priority

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Erros do pedido de atualização.
var (
	ErrRunning  = errors.New("atualização em andamento")
	ErrUpToDate = errors.New("nada a consultar")
)

// De onde veio o par aparelho + CVE.
const (
	FromAnalysis = "analysis" // Analisar aparelho
	FromFirmware = "firmware" // busca do firmware do roteador
)

// De onde veio cada resposta da árvore.
const (
	BasisKEV     = "kev"     // catálogo KEV
	BasisCISA    = "cisa"    // avaliação SSVC da CISA
	BasisCVSS    = "cvss"    // vetor CVSS
	BasisAssumed = "assumed" // sem dado: valor mais cauteloso
)

// Item é uma linha da fila: um aparelho e uma CVE.
type Item struct {
	Position int   `json:"position"`
	Class    Class `json:"class"`
	// CISAClass: classe da tabela da CISA, só quando o piso subiu o item.
	CISAClass   Class  `json:"cisa_class,omitempty"`
	CVE         string `json:"cve"`
	DeviceID    string `json:"device_id,omitempty"`
	DeviceName  string `json:"device_name"`
	DeviceIP    string `json:"device_ip"`
	DeviceState string `json:"device_state,omitempty"`
	// Confirmed: a CVE se aplica. false = provável, a conferir no aparelho.
	Confirmed bool   `json:"confirmed"`
	Source    string `json:"source"`

	Exploitation      string `json:"exploitation"`
	ExploitationBasis string `json:"exploitation_basis"`
	KEVAdded          string `json:"kev_added,omitempty"`
	Automatable       bool   `json:"automatable"`
	TotalImpact       bool   `json:"total_impact"`
	ImpactBasis       string `json:"impact_basis"`

	Importance string `json:"importance"`
	// ImportanceAssumed: falta resposta do técnico e ela pode mudar a classe.
	ImportanceAssumed bool   `json:"importance_assumed"`
	ClassIfHigh       Class  `json:"class_if_high,omitempty"`
	Stop              string `json:"stop"`
	StopNote          string `json:"stop_note,omitempty"`
	Leak              string `json:"leak"`
	LeakNote          string `json:"leak_note,omitempty"`

	Exposed    bool     `json:"exposed"`
	EPSS       *float64 `json:"epss"`
	EPSSPct    *float64 `json:"epss_percentile"`
	EPSSDate   string   `json:"epss_date,omitempty"`
	CVSS       *float64 `json:"cvss"`
	CVSSSource string   `json:"cvss_source,omitempty"`
}

// Due é o que a próxima atualização vai pedir à internet (a janela de
// confirmação mostra antes).
type Due struct {
	CVEs       []string `json:"cves"`
	RecordHost string   `json:"record_host"`
	EPSS       bool     `json:"epss"`
	EPSSHost   string   `json:"epss_host"`
	KEVHosts   []string `json:"kev_hosts"`
}

func (d *Due) empty() bool { return len(d.CVEs) == 0 && !d.EPSS && len(d.KEVHosts) == 0 }

// View é a tela Prioridades.
type View struct {
	RuleVersion string  `json:"rule_version"`
	Items       []*Item `json:"items"`
	// Analyzed e Devices: cobertura. Só aparelho analisado tem CVE na fila.
	Analyzed int `json:"analyzed"`
	Devices  int `json:"devices"`
	// OtherFindings: achados abertos sem CVE (ficam em Riscos da rede).
	OtherFindings int `json:"other_findings"`
	// FactsAt: consulta mais antiga entre as CVEs da fila ("" = falta consultar alguma).
	FactsAt string   `json:"facts_at,omitempty"`
	Due     Due      `json:"due"`
	Running bool     `json:"running"`
	Errors  []string `json:"errors"`
}

// Options configura o serviço.
type Options struct {
	DB     *sql.DB
	Engine *inventory.Engine
	KEV    *fwvuln.KEV
	Logger *slog.Logger
	Now    func() time.Time
	Client *http.Client
	// RecordURL e EPSSURL trocam os endereços (testes).
	RecordURL string
	EPSSURL   string
}

// Service calcula a fila a cada leitura e busca os dados das CVEs em segundo
// plano, uma atualização por vez no servidor.
type Service struct {
	o  Options
	bg context.Context

	mu      sync.Mutex
	running string // rede que pediu a atualização
	errs    map[string][]string
}

// NewService cria o serviço. bg é cancelado no desligamento.
func NewService(bg context.Context, o Options) *Service {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Client == nil {
		o.Client = &http.Client{}
	}
	if o.RecordURL == "" {
		o.RecordURL = RecordURL
	}
	if o.EPSSURL == "" {
		o.EPSSURL = EPSSURL
	}
	return &Service{o: o, bg: bg, errs: map[string][]string{}}
}

func (s *Service) nowStr() string { return store.FormatTime(s.o.Now()) }

// pair é um aparelho + CVE, antes da regra.
type pair struct {
	device    string // "" = roteador sem aparelho na lista
	router    string
	cve       string
	confirmed bool
	source    string
	cvss      float64 // -1 = sem nota
	vector    string
	kev       string
}

// pairs junta as CVEs da última análise de cada aparelho e da última busca do
// firmware de cada roteador. analyzed = aparelhos com análise concluída.
func (s *Service) pairs(ctx context.Context, networkID string) (out []pair, analyzed map[string]bool, err error) {
	analyzed = map[string]bool{}
	// "scan" é o Scan ativo: outro formato, sem CVE.
	rows, err := s.o.DB.QueryContext(ctx, `SELECT COALESCE(d.merged_into, d.id), v.result_json, v.candidates_json
		FROM vuln_analyses v JOIN devices d ON d.id = v.device_id
		WHERE v.network_id = ? AND v.status = 'ok' AND v.level <> 'scan' AND v.result_json IS NOT NULL
		ORDER BY v.analyzed_at DESC, v.id DESC`, networkID)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var dev, result, cands string
		if err := rows.Scan(&dev, &result, &cands); err != nil {
			return nil, nil, err
		}
		if analyzed[dev] {
			continue
		}
		var r ai.Result
		if err := json.Unmarshal([]byte(result), &r); err != nil {
			s.o.Logger.Warn("análise ilegível fora da fila", "device", dev, "err", err)
			continue
		}
		analyzed[dev] = true
		var cs []ai.Candidate
		_ = json.Unmarshal([]byte(cands), &cs)
		vectors := map[string]string{}
		for _, c := range cs {
			vectors[c.ID] = c.Vector
		}
		for _, f := range r.Findings {
			if f.Applies == "sim" || f.Applies == "provavel" {
				out = append(out, pair{device: dev, cve: f.CVEID, confirmed: f.Applies == "sim", source: FromAnalysis,
					cvss: f.CVSS, vector: vectors[f.CVEID], kev: f.KEVAdded})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	fw, err := s.firmwarePairs(ctx, networkID)
	return append(out, fw...), analyzed, err
}

func (s *Service) firmwarePairs(ctx context.Context, networkID string) ([]pair, error) {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT r.id, v.value, COALESCE(json_extract(f.value, '$.version'), ''),
		COALESCE((SELECT d.id FROM devices d WHERE d.router_id = r.id AND d.is_gateway = 1 AND d.merged_into IS NULL
			ORDER BY d.last_seen_at DESC LIMIT 1), '')
		FROM routers r JOIN settings v ON v.key = 'router_vulns.' || r.id LEFT JOIN settings f ON f.key = 'router_fw.' || r.id
		WHERE r.network_id = ? AND v.value <> '' ORDER BY r.id`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []pair
	for rows.Next() {
		var router, raw, version, dev string
		if err := rows.Scan(&router, &raw, &version, &dev); err != nil {
			return nil, err
		}
		var r fwvuln.Result
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			s.o.Logger.Warn("busca de firmware ilegível fora da fila", "router", router, "err", err)
			continue
		}
		for _, c := range r.CVEs {
			// Mesmo critério dos achados router_kev e router_cve.
			if c.Status == fwvuln.CVEAffected || (c.Status == fwvuln.CVEUnknown && c.KEVAdded != "") {
				out = append(out, pair{device: dev, router: router, cve: c.ID, source: FromFirmware, cvss: c.CVSS, vector: c.Vector,
					// Versão trocada depois da busca: o resultado antigo vira "a conferir".
					confirmed: c.Status == fwvuln.CVEAffected && r.Version == version, kev: c.KEVAdded})
			}
		}
	}
	return out, rows.Err()
}

// merge junta a mesma CVE no mesmo aparelho vinda de duas fontes: fica a confirmada.
func merge(ps []pair) []pair {
	idx := map[string]int{}
	var out []pair
	for _, p := range ps {
		k := p.device + "|" + p.router + "|" + p.cve
		if p.device != "" {
			k = p.device + "|" + p.cve
		}
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, p)
			continue
		}
		if p.confirmed && !out[i].confirmed {
			p.kev = firstOf(p.kev, out[i].kev)
			out[i] = p
		} else {
			out[i].kev = firstOf(out[i].kev, p.kev)
		}
	}
	return out
}

func firstOf(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// exposure: aparelhos com porta aberta para a internet. ips vem das regras
// UPnP do roteador; gateway = o Shodan viu porta aberta no IP público.
func (s *Service) exposure(ctx context.Context, networkID string) (ips map[string]bool, gateway bool, others int, err error) {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT rule_key, COALESCE(json_extract(detail_json, '$.internal_client'), ''), severity FROM findings
		WHERE network_id = ? AND status = 'open'`, networkID)
	if err != nil {
		return nil, false, 0, err
	}
	defer func() { _ = rows.Close() }()
	ips = map[string]bool{}
	for rows.Next() {
		var rule, client, sev string
		if err := rows.Scan(&rule, &client, &sev); err != nil {
			return nil, false, 0, err
		}
		switch rule {
		case inventory.RuleUPnPMap:
			ips[client] = true
		case inventory.RuleInetPort:
			gateway = true
		}
		if sev != "info" && rule != inventory.RuleRouterKEV && rule != inventory.RuleRouterCVE {
			others++
		}
	}
	return ips, gateway, others, rows.Err()
}

// Queue calcula a fila da rede com o que está guardado, sem ir à internet.
func (s *Service) Queue(ctx context.Context, networkID string) (*View, error) {
	devs, err := s.o.Engine.Devices(ctx, networkID)
	if err != nil {
		return nil, err
	}
	ps, analyzed, err := s.pairs(ctx, networkID)
	if err != nil {
		return nil, err
	}
	facts, err := s.loadFacts(ctx)
	if err != nil {
		return nil, err
	}
	ips, gateway, others, err := s.exposure(ctx, networkID)
	if err != nil {
		return nil, err
	}
	v := &View{RuleVersion: RuleVersion, Items: []*Item{}, Devices: len(devs), OtherFindings: others, Errors: []string{}}
	byID := map[string]*inventory.Device{}
	for i := range devs {
		byID[devs[i].ID] = &devs[i]
		if analyzed[devs[i].ID] {
			v.Analyzed++
		}
	}
	var ids []string
	for _, p := range merge(ps) {
		d := byID[p.device]
		if d == nil && p.device != "" {
			continue // aparelho levado para outra rede
		}
		if d == nil {
			d = &inventory.Device{IsGateway: true}
		}
		it := s.decide(p, facts[p.cve], d)
		it.Exposed = d.IsGateway && gateway || d.IP != "" && ips[d.IP]
		for _, c := range d.Cards {
			it.Exposed = it.Exposed || c.Present && ips[c.IP]
		}
		v.Items = append(v.Items, it)
		ids = append(ids, p.cve)
	}
	slices.SortFunc(v.Items, compare)
	for i, it := range v.Items {
		it.Position = i + 1
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	v.Due = s.due(ctx, ids, facts)
	v.FactsAt = oldest(ids, facts)
	s.mu.Lock()
	v.Running = s.running != ""
	v.Errors = append(v.Errors, s.errs[networkID]...)
	s.mu.Unlock()
	return v, nil
}

func (s *Service) decide(p pair, f Facts, d *inventory.Device) *Item {
	it := &Item{CVE: p.cve, DeviceID: d.ID, DeviceName: firstOf(d.Name, d.Hostname, d.Vendor), DeviceIP: d.IP, DeviceState: d.State,
		Confirmed: p.confirmed, Source: p.source, Stop: d.Criticality, StopNote: d.Impact, Leak: d.Leak, LeakNote: d.LeakData,
		EPSS: f.EPSS, EPSSPct: f.EPSSPct, EPSSDate: f.EPSSDate}

	// Nota e vetor da mesma fonte: o registro da CVE ou, sem ele, o NVD.
	vector := f.Vector
	if f.CVSS != nil {
		it.CVSS, it.CVSSSource = f.CVSS, f.CVSSSource
	} else if p.cvss >= 0 {
		it.CVSS, it.CVSSSource, vector = &p.cvss, "NVD", p.vector
	}

	it.KEVAdded = firstOf(p.kev, f.KEVAdded, s.o.KEV.Added(p.cve))
	switch {
	case it.KEVAdded != "":
		it.Exploitation, it.ExploitationBasis = ExploitActive, BasisKEV
	case f.Exploitation != "":
		it.Exploitation, it.ExploitationBasis = f.Exploitation, BasisCISA
	default:
		it.Exploitation, it.ExploitationBasis = ExploitNone, BasisAssumed
	}
	if f.Automatable != nil && f.Total != nil {
		it.Automatable, it.TotalImpact, it.ImpactBasis = *f.Automatable, *f.Total, BasisCISA
	} else if auto, total, ok := fromVector(vector); ok {
		it.Automatable, it.TotalImpact, it.ImpactBasis = auto, total, BasisCVSS
	} else {
		it.Automatable, it.TotalImpact, it.ImpactBasis = true, true, BasisAssumed
	}
	it.Importance, it.ImportanceAssumed = Importance(d.Criticality, d.Leak)
	it.Class, it.CISAClass = Decide(it.Exploitation, it.Automatable, it.TotalImpact, it.Importance)
	if it.ImportanceAssumed {
		if c, _ := Decide(it.Exploitation, it.Automatable, it.TotalImpact, High); c != it.Class {
			it.ClassIfHigh = c
		}
	}
	return it
}

func (s *Service) stale(at string, ttl time.Duration) bool {
	t, err := store.ParseTime(at)
	return err != nil || s.o.Now().Sub(t) >= ttl
}

func (s *Service) due(ctx context.Context, ids []string, facts map[string]Facts) Due {
	d := Due{CVEs: []string{}, RecordHost: hostOf(s.o.RecordURL), EPSSHost: hostOf(s.o.EPSSURL), KEVHosts: []string{}}
	for _, id := range ids {
		if _, ok := recordPath(id); ok && s.stale(facts[id].RecordAt, recordFresh) {
			d.CVEs = append(d.CVEs, id)
		}
		d.EPSS = d.EPSS || s.stale(facts[id].EPSSAt, epssFresh)
	}
	if len(ids) > 0 && !s.o.KEV.Info(ctx).Fresh {
		d.KEVHosts = s.o.KEV.Hosts()
	}
	return d
}

func oldest(ids []string, facts map[string]Facts) string {
	out := ""
	for _, id := range ids {
		f := facts[id]
		if f.RecordAt == "" || f.EPSSAt == "" {
			return ""
		}
		if m := min(f.RecordAt, f.EPSSAt); out == "" || m < out {
			out = m
		}
	}
	return out
}

// Refresh busca em segundo plano o que falta para a fila da rede e devolve o
// que vai sair do servidor.
func (s *Service) Refresh(ctx context.Context, networkID string) (Due, error) {
	v, err := s.Queue(ctx, networkID)
	if err != nil {
		return Due{}, err
	}
	if v.Due.empty() {
		return v.Due, ErrUpToDate
	}
	s.mu.Lock()
	if s.running != "" {
		s.mu.Unlock()
		return v.Due, ErrRunning
	}
	s.running = networkID
	delete(s.errs, networkID)
	s.mu.Unlock()
	all := map[string]bool{}
	for _, it := range v.Items {
		all[it.CVE] = true
	}
	go s.run(networkID, v.Due, all)
	return v.Due, nil
}

func (s *Service) run(networkID string, d Due, all map[string]bool) {
	ctx, cancel := context.WithTimeout(s.bg, 15*time.Minute)
	defer cancel()
	var errs []string
	fail := func(host string, err error) {
		errs = append(errs, host)
		s.o.Logger.Warn("dados das CVEs: consulta falhou", "host", host, "err", err)
	}
	defer func() {
		s.mu.Lock()
		s.running = ""
		if len(errs) > 0 {
			s.errs[networkID] = errs
		}
		s.mu.Unlock()
	}()
	if len(d.KEVHosts) > 0 {
		if _, err := s.o.KEV.Refresh(ctx); err != nil {
			fail(strings.Join(d.KEVHosts, ", "), err)
		}
	}
	failed := 0
	var last error
	for _, id := range d.CVEs {
		f, found, err := s.fetchRecord(ctx, id)
		if err == nil {
			err = s.saveRecord(ctx, id, f, found)
		}
		if err != nil {
			last = err
			// Três falhas: o endereço não responde, não insiste no resto.
			if failed++; failed >= 3 {
				break
			}
		}
	}
	if failed > 0 {
		fail(d.RecordHost, last)
	}
	if d.EPSS {
		if err := s.refreshEPSS(ctx, all); err != nil {
			fail(d.EPSSHost, err)
		}
	}
}

func (s *Service) refreshEPSS(ctx context.Context, all map[string]bool) error {
	rows, date, err := s.fetchEPSS(ctx, all)
	if err != nil {
		return err
	}
	tx, err := s.o.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.nowStr()
	for id := range all {
		var score, pct any
		if r, ok := rows[id]; ok {
			score, pct = r.score, r.pct
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cve_facts (cve_id, epss_at, epss, epss_percentile, epss_date) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(cve_id) DO UPDATE SET epss_at = excluded.epss_at, epss = excluded.epss,
			epss_percentile = excluded.epss_percentile, epss_date = excluded.epss_date`, id, now, score, pct, date); err != nil {
			return fmt.Errorf("gravar EPSS: %w", err)
		}
	}
	return tx.Commit()
}
