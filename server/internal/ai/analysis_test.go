package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVendorWordAndQueries(t *testing.T) {
	for in, want := range map[string]string{
		"TP-LINK TECHNOLOGIES CO.,LTD.":                  "tp-link",
		"Apple, Inc.":                                    "apple",
		"Hangzhou Hikvision Digital Technology Co.,Ltd.": "hikvision",
		"LG Electronics":                                 "lg",
		"AVM GmbH (UPnP)":                                "avm",
		"":                                               "",
		"ZTE Corporation":                                "zte",
		"D-Link International":                           "d-link",
	} {
		if got := VendorWord(in); got != want {
			t.Errorf("VendorWord(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ProductTokens("Linux/3.14 UPnP/1.0 MiniUPnPd/2.1, Portable SDK for UPnP devices/1.6.22"); strings.Join(got, "|") != "miniupnpd 2.1|devices 1.6.22" {
		t.Fatalf("ProductTokens = %q", got)
	}
	d := Dossier{Vendor: "TP-LINK TECHNOLOGIES CO.,LTD.", Model: "Archer C6", SSDPServer: "Linux/3.14 UPnP/1.0 MiniUPnPd/2.1"}
	if q := d.Queries(); strings.Join(q, "|") != "tp-link archer c6|miniupnpd 2.1" {
		t.Fatalf("Queries = %q", q)
	}
	if q := (Dossier{Vendor: "Apple"}).Queries(); len(q) != 0 {
		t.Fatalf("sem modelo nem software não busca: %q", q)
	}
}

func TestPrivateDataWarning(t *testing.T) {
	known := KnownNotIn([]string{"192.168.0.10", "aa:bb:cc:dd:ee:ff", "cam", "Câmera da sala"}, "Tipo detectado: câmera")
	if strings.Join(known, "|") != "192.168.0.10|aa:bb:cc:dd:ee:ff|Câmera da sala" {
		t.Fatalf("known = %q", known)
	}
	if w := PrivateDataWarning("texto limpo", known, "pt"); w != "" {
		t.Fatalf("aviso falso: %q", w)
	}
	if w := PrivateDataWarning("veja a câmera da sala", known, "pt"); !strings.Contains(w, `"Câmera da sala"`) {
		t.Fatalf("nome: %q", w)
	}
	if w := PrivateDataWarning("mac 11-22-33-44-55-66", nil, "en"); !strings.Contains(w, "looks like a MAC (11-22-33-44-55-66)") {
		t.Fatalf("mac: %q", w)
	}
	if w := PrivateDataWarning("ip 172.20.1.5 e 8.8.8.8", nil, "pt"); !strings.Contains(w, "IP da rede local (172.20.1.5)") {
		t.Fatalf("ip: %q", w)
	}
}

func TestUserTextLevels(t *testing.T) {
	var cands []Candidate
	for i := 0; i < 25; i++ {
		cands = append(cands, Candidate{ID: "CVE-2024-" + string(rune('A'+i)), Score: float64(i) / 3, Severity: "HIGH",
			Desc: strings.Repeat("x", 800), Published: "2024-01-02"})
	}
	cands = TopCandidates(cands)
	lines := (Dossier{Type: "Câmera", PortsChecked: true, OpenTCP: []int{80, 554}, TCPTested: 94}).Lines("pt")
	quick := UserText(LevelByID("rapida"), "pt", lines, cands)
	if !strings.Contains(quick, "CVEs candidatas do NVD (as 10 mais graves de 25)") || strings.Count(quick, "\nCVE-") != 10 {
		t.Fatalf("rápida:\n%s", quick)
	}
	if !strings.Contains(quick, "- Portas TCP abertas: 80, 554 (94 portas comuns em casa testadas)") {
		t.Fatalf("dossiê:\n%s", quick)
	}
	// A mais grave vem primeiro e a descrição é cortada em 300 caracteres.
	if !strings.Contains(quick, cands[0].ID+" | CVSS 8.0 | HIGH | publicada 2024-01-02 | "+strings.Repeat("x", 300)+"...") {
		t.Fatalf("linha da CVE:\n%s", quick)
	}
	deep := UserText(LevelByID("profunda"), "en", lines, cands)
	if !strings.Contains(deep, "Candidate CVEs from the NVD (25)") || strings.Count(deep, "\nCVE-") != 25 {
		t.Fatalf("profunda:\n%s", deep)
	}
	none := UserText(LevelByID("padrao"), "pt", lines, nil)
	if !strings.Contains(none, "Nenhuma CVE candidata foi encontrada no NVD") {
		t.Fatalf("sem candidatas:\n%s", none)
	}
}

const nvdBody = `{"totalResults": 3, "vulnerabilities": [
 {"cve": {"id": "CVE-2023-1111", "vulnStatus": "Analyzed", "published": "2023-03-01T10:00:00.000",
   "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Buffer overflow\nin the web panel."}],
   "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
 {"cve": {"id": "CVE-2022-2222", "vulnStatus": "Analyzed", "published": "2022-05-01T10:00:00.000",
   "descriptions": [{"lang": "en", "value": "Weak password."}],
   "metrics": {"cvssMetricV2": [{"baseSeverity": "MEDIUM", "cvssData": {"baseScore": 5.0}}]}}},
 {"cve": {"id": "CVE-2021-3333", "vulnStatus": "Rejected", "descriptions": [{"lang": "en", "value": "** REJECT **"}]}}
]}`

// fakeClaude responde como a API de Messages. answer é o texto JSON devolvido.
type fakeClaude struct {
	mu       sync.Mutex
	bodies   []map[string]any
	headers  []http.Header
	answer   string
	stop     string
	model    string
	status   int
	requests atomic.Int32
}

func (f *fakeClaude) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/v1/messages") {
		http.NotFound(w, r)
		return
	}
	f.requests.Add(1)
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.mu.Lock()
	f.bodies = append(f.bodies, m)
	f.headers = append(f.headers, r.Header.Clone())
	answer, stop, model, status := f.answer, f.stop, f.model, f.status
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
		return
	}
	if stop == "" {
		stop = "end_turn"
	}
	resp := map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": model, "stop_reason": stop,
		"content": []map[string]any{{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "text", "text": answer}},
		"usage":   map[string]any{"input_tokens": 2000, "output_tokens": 1000}}
	_ = json.NewEncoder(w).Encode(resp)
}

// clockSkew adianta o relógio do serviço sem corrida com as goroutines.
var clockSkew atomic.Int64

func setupAnalysis(t *testing.T, fc *fakeClaude) (*Analyzer, *Service, func() []map[string]any, *atomic.Int32) {
	t.Helper()
	db := newDB(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('r1', 'net_default', 'k1', '2026-12-20T00:00:00Z')`,
		`INSERT INTO devices (id, router_id, presence_state, first_seen_at, last_seen_at) VALUES ('d1', 'r1', 'online', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	nvdHits := &atomic.Int32{}
	nvdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nvdHits.Add(1)
		if r.URL.Path != "/rest/json/cves/2.0" || r.URL.Query().Get("resultsPerPage") != "200" || !r.URL.Query().Has("noRejected") {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(nvdBody))
	}))
	t.Cleanup(nvdSrv.Close)
	claude := httptest.NewServer(fc)
	t.Cleanup(claude.Close)
	svc := New(db.DB, Options{Vault: newVault(t), BaseURL: claude.URL, Now: func() time.Time { return time.Now().Add(time.Duration(clockSkew.Load())) }})
	if err := svc.SetKey(ctx, "sk-ant-api03-teste-0001"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	nvd := NewNVD(db.DB, nvdSrv.URL, nil, nil)
	nvd.SetGap(time.Millisecond)
	var audits []map[string]any
	var amu sync.Mutex
	an := NewAnalyzer(ctx, svc, nvd, func(_ context.Context, userID, net, dev string, d map[string]any) {
		amu.Lock()
		defer amu.Unlock()
		d["_user"], d["_net"], d["_dev"] = userID, net, dev
		audits = append(audits, d)
	}, nil)
	get := func() []map[string]any {
		amu.Lock()
		defer amu.Unlock()
		return append([]map[string]any(nil), audits...)
	}
	return an, svc, get, nvdHits
}

func waitState(t *testing.T, an *Analyzer, id string, states ...string) SessionView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		v, err := an.Get(id, "u1", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range states {
			if v.State == s && (v.State != StateReady || v.Texts != nil) {
				return v
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("estado %v não chegou", states)
	return SessionView{}
}

func target() Target {
	return Target{NetworkID: "net_default", DeviceID: "d1", DeviceName: "Câmera da sala",
		Dossier: Dossier{Type: "Câmera", Vendor: "Hikvision", Model: "DS-2CD", SSDPServer: "Linux/3.14 UPnP/1.0 MiniUPnPd/2.1",
			PortsChecked: true, OpenTCP: []int{80, 554}},
		Known: []string{"192.168.0.10", "aa:bb:cc:dd:ee:ff", "Câmera da sala"}}
}

func TestAnalysisFlow(t *testing.T) {
	fc := &fakeClaude{model: "claude-opus-5", answer: `{"summary": "Resumo.", "findings": [
		{"cve_id": "cve-2023-1111", "applies": "provavel", "reason": "r", "plain_explanation": "p", "recommendation": "a"},
		{"cve_id": "CVE-2020-9999", "applies": "sim", "reason": "inventada", "plain_explanation": "", "recommendation": ""},
		{"cve_id": "CVE-2022-2222", "applies": "improvavel", "reason": "r2", "plain_explanation": "p2", "recommendation": "a2"}],
		"general_recommendations": ["Feche o Telnet."], "not_verified": ["Versão do firmware."]}`}
	an, svc, audits, nvdHits := setupAnalysis(t, fc)
	ctx := context.Background()

	v, err := an.Start(ctx, "u1", "pt", target())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(v.Queries, "|") != "hikvision ds-2cd|miniupnpd 2.1" {
		t.Fatalf("buscas = %q", v.Queries)
	}
	v = waitState(t, an, v.ID, StateReady)
	if v.Candidates != 2 || v.Level != "profunda" || len(v.Notes) != 2 || !strings.Contains(v.Notes[0], `Busca "hikvision ds-2cd": 3 resultado(s) no NVD.`) {
		t.Fatalf("pronto = %+v", v)
	}
	// O nome que o app não pôs no texto entra no aviso; o tipo não.
	if strings.Join(v.Known, "|") != "192.168.0.10|aa:bb:cc:dd:ee:ff|Câmera da sala" {
		t.Fatalf("known = %q", v.Known)
	}
	if _, err := an.Get(v.ID, "outro", false); !errors.Is(err, ErrNoSession) {
		t.Fatalf("outro usuário vê a sessão: %v", err)
	}
	// Segunda análise do mesmo aparelho: busca do cache, sem ir ao NVD.
	hits := nvdHits.Load()
	v2, _ := an.Start(ctx, "u1", "en", target())
	v2 = waitState(t, an, v2.ID, StateReady)
	if nvdHits.Load() != hits || !strings.Contains(v2.Notes[0], "from the 7-day cache") {
		t.Fatalf("cache: hits %d→%d notas %q", hits, nvdHits.Load(), v2.Notes)
	}
	an.Cancel(v2.ID, "u1", false)

	text := v.Texts["padrao"] + "\nNome: Câmera da sala"
	if _, err := an.Send(ctx, v.ID, "u1", false, "padrao", "  "); !errors.Is(err, ErrEmptyText) {
		t.Fatalf("texto vazio: %v", err)
	}
	if _, err := an.Send(ctx, v.ID, "u1", false, "padrao", text); err != nil {
		t.Fatal(err)
	}
	if _, err := an.Send(ctx, v.ID, "u1", false, "padrao", text); !errors.Is(err, ErrNotReady) {
		t.Fatalf("envio duplo: %v", err)
	}
	v = waitState(t, an, v.ID, StateDone)
	r := v.Result
	if r == nil || !r.Saved || r.Yes != 0 || r.Likely != 1 || r.Sent != 2 || len(r.Findings) != 2 || r.Findings[0].CVEID != "CVE-2023-1111" ||
		r.Findings[0].CVSS != 9.8 || r.Findings[0].Severity != "CRITICAL" || strings.Join(r.Dropped, ",") != "CVE-2020-9999" ||
		r.ServedModel != "claude-opus-5" || r.Level != "padrao" {
		t.Fatalf("resultado = %+v", r)
	}
	// Custo pelo modelo que respondeu (reserva Opus 5: 5/25).
	if want := (2000*5.0 + 1000*25.0) / 1e6; r.CostUSD != want {
		t.Fatalf("custo = %v, want %v", r.CostUSD, want)
	}

	// Requisição: Sonnet, effort medium, reserva automática, texto exato.
	fc.mu.Lock()
	body, hdr := fc.bodies[0], fc.headers[0]
	fc.mu.Unlock()
	if body["model"] != "claude-sonnet-5-5" || body["max_tokens"] != float64(12000) || body["fallbacks"] != "default" ||
		hdr.Get("anthropic-beta") != "server-side-fallback-2026-07-01" || hdr.Get("anthropic-version") != "2026-10-21" {
		t.Fatalf("corpo = %v headers = %v", body, hdr)
	}
	oc := body["output_config"].(map[string]any)
	if oc["effort"] != "medium" || oc["format"].(map[string]any)["type"] != "json_schema" {
		t.Fatalf("output_config = %v", oc)
	}
	msg := body["messages"].([]any)[0].(map[string]any)
	if c := msg["content"].([]any)[0].(map[string]any); c["text"] != text {
		t.Fatalf("texto enviado diferente: %v", c)
	}
	if _, ok := body["temperature"]; ok {
		t.Fatal("temperature não pode ir (400 na versão 2026-10-21)")
	}

	// Gravado: análise, histórico, consumo e auditoria.
	var sentText, hash, warn string
	var bytes int
	if err := svc.db.QueryRowContext(ctx, `SELECT sent_text, sent_hash, sent_bytes, private_warning FROM vuln_analyses WHERE id = ?`,
		r.AnalysisID).Scan(&sentText, &hash, &bytes, &warn); err != nil {
		t.Fatal(err)
	}
	if sentText != text || len(hash) != 64 || bytes != len(text) || !strings.Contains(warn, "Câmera da sala") {
		t.Fatalf("gravado: %q %q %d %q", sentText, hash, bytes, warn)
	}
	var hv string
	if err := svc.db.QueryRowContext(ctx, `SELECT new_value FROM device_history WHERE device_id = 'd1' AND kind = 'analyzed'`).Scan(&hv); err != nil || hv != "0 1 2" {
		t.Fatalf("histórico = %q %v", hv, err)
	}
	u, err := svc.Usage(ctx, Scope{All: true})
	if err != nil || u.Analysis.Count != 1 {
		t.Fatalf("consumo = %+v %v", u, err)
	}
	if au := audits(); len(au) != 1 || au[0]["outcome"] != "ok" || au[0]["sent_hash"] != hash || au[0]["_dev"] != "d1" {
		t.Fatalf("auditoria = %v", au)
	}
	list, err := an.DeviceAnalyses(ctx, "d1")
	if err != nil || len(list) != 1 || list[0].SentText != nil || list[0].Status != "ok" {
		t.Fatalf("lista = %+v %v", list, err)
	}

	// 90 dias depois, o texto some e o hash fica.
	clockSkew.Store(int64(91 * 24 * time.Hour))
	defer clockSkew.Store(0)
	if n, err := an.PurgeTexts(ctx); err != nil || n != 1 {
		t.Fatalf("purga = %d %v", n, err)
	}
	x, err := an.GetAnalysis(ctx, r.AnalysisID)
	if err != nil || x.SentText != nil || x.SentHash != hash || x.TextPurgedAt == "" || x.Result == nil {
		t.Fatalf("depois da purga = %+v %v", x, err)
	}
}

func TestAnalysisFailures(t *testing.T) {
	fc := &fakeClaude{model: "claude-haiku-5-5", stop: "refusal"}
	an, svc, audits, _ := setupAnalysis(t, fc)
	ctx := context.Background()
	v, _ := an.Start(ctx, "u1", "pt", target())
	v = waitState(t, an, v.ID, StateReady)
	if _, err := an.Send(ctx, v.ID, "u1", false, "rapida", v.Texts["rapida"]); err != nil {
		t.Fatal(err)
	}
	v = waitState(t, an, v.ID, StateReady)
	for v.Error == "" {
		v = waitState(t, an, v.ID, StateReady)
	}
	if !strings.Contains(v.Error, "Rápida, que não tem modelo reserva") || v.LastText != v.Texts["rapida"] {
		t.Fatalf("recusa: %+v", v)
	}
	fc.mu.Lock()
	if _, ok := fc.bodies[0]["fallbacks"]; ok || fc.headers[0].Get("anthropic-beta") != "" {
		t.Fatal("Rápida não manda reserva")
	}
	fc.stop, fc.status = "", http.StatusUnauthorized
	fc.mu.Unlock()
	if _, err := an.Send(ctx, v.ID, "u1", false, "profunda", "texto qualquer"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	v = waitState(t, an, v.ID, StateReady)
	for !strings.Contains(v.Error, "HTTP 401") {
		time.Sleep(10 * time.Millisecond)
		v = waitState(t, an, v.ID, StateReady)
	}
	if !strings.Contains(v.Error, "Confira a chave em Ajustes") {
		t.Fatalf("401: %q", v.Error)
	}
	// As duas tentativas saíram e ficam registradas como falha; nada no histórico.
	var failed, hist int
	_ = svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vuln_analyses WHERE status = 'failed'`).Scan(&failed)
	_ = svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_history WHERE kind = 'analyzed'`).Scan(&hist)
	if failed != 2 || hist != 0 || len(audits()) != 2 || audits()[1]["outcome"] != "failed" {
		t.Fatalf("falhas = %d hist = %d audits = %v", failed, hist, audits())
	}
	// Recusa é cobrada: entra no consumo.
	u, _ := svc.Usage(ctx, Scope{All: true})
	if u.Analysis.Count != 1 {
		t.Fatalf("consumo da recusa = %+v", u.Analysis)
	}
	// Desligada: não abre nem envia.
	_ = svc.SetEnabled(ctx, false)
	if _, err := an.Start(ctx, "u1", "pt", target()); !errors.Is(err, ErrAIOff) {
		t.Fatalf("desligada: %v", err)
	}
}

// Aparelho sem modelo nem software: nenhuma busca, e as listas saem como [] no
// JSON (null derrubava a tela).
func TestAnalysisNoQueriesJSON(t *testing.T) {
	an, _, _, nvdHits := setupAnalysis(t, &fakeClaude{model: "claude-opus-5-5"})
	tg := Target{NetworkID: "net_default", DeviceID: "d1", DeviceName: "Roteador", Dossier: Dossier{Type: "Roteador"}}
	v, err := an.Start(context.Background(), "u1", "en", tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []SessionView{v, waitState(t, an, v.ID, StateReady)} {
		b, _ := json.Marshal(view)
		if strings.Contains(string(b), "null") {
			t.Fatalf("null no JSON: %s", b)
		}
	}
	if nvdHits.Load() != 0 {
		t.Fatal("buscou no NVD sem modelo")
	}
	r := filterAnswer(Answer{Summary: "x"}, map[string]bool{}, nil)
	if b, _ := json.Marshal(r); strings.Contains(string(b), "null") {
		t.Fatalf("null no resultado: %s", b)
	}
}
