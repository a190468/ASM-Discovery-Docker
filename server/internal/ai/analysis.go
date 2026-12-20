package ai

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// Analisar aparelho (AnalysisWindow e SendReviewWindow da v0.8.5).
//
// Cada análise é uma sessão em memória no servidor: busca no NVD, espera o
// técnico revisar o texto e manda ao Claude. Fechar o navegador não perde a
// sessão; ela some depois de sessionTTL sem uso ou num reinício do servidor.
// O servidor envia exatamente o texto que o técnico aprovou.

// Estados da sessão.
const (
	StateNVD     = "nvd"     // buscando no NVD
	StateReady   = "ready"   // pronto para revisar e enviar (ou reenviar depois de falha)
	StateSending = "sending" // aguardando o Claude
	StateDone    = "done"    // resultado gravado
)

const (
	sessionTTL     = 2 * time.Hour
	maxSessions    = 64
	claudeTimeout  = 600 * time.Second
	maxSentBytes   = 200 << 10
	settingLevel   = "ai.level"
	textRetention  = 90 * 24 * time.Hour
	historyOrigin  = "analysis"
	historyKind    = "analyzed"
	maxAnswerBytes = 1 << 20
)

// Erros das sessões.
var (
	ErrNoSession   = errors.New("análise não encontrada")
	ErrNotReady    = errors.New("a análise não está pronta para envio")
	ErrEmptyText   = errors.New("texto vazio ou grande demais")
	ErrAIOff       = errors.New("análise com Claude desligada ou sem chave")
	ErrTooManyRuns = errors.New("muitas análises abertas no servidor")
)

// Target é o aparelho a analisar, montado pela API a partir do inventário.
type Target struct {
	NetworkID  string
	DeviceID   string
	DeviceName string
	Dossier    Dossier
	// Known: o que identifica o aparelho na rede (IP, MAC, nomes). O aviso de
	// dado privado procura isso no texto.
	Known []string
}

// AuditFunc grava ai.analyze na auditoria.
type AuditFunc func(ctx context.Context, userID, networkID, deviceID string, detail map[string]any)

// Finding é um item da resposta.
type Finding struct {
	CVEID            string  `json:"cve_id"`
	Applies          string  `json:"applies"` // sim | provavel | improvavel
	Reason           string  `json:"reason"`
	PlainExplanation string  `json:"plain_explanation"`
	Recommendation   string  `json:"recommendation"`
	CVSS             float64 `json:"cvss"`
	Severity         string  `json:"severity"`
	// KEVAdded: a CVE está no catálogo KEV da CISA desde esta data (vem do
	// NVD ou do catálogo guardado). Vazio = não está.
	KEVAdded string `json:"kev_added,omitempty"`
}

// Answer é a resposta do Claude no esquema SchemaText.
type Answer struct {
	Summary                string    `json:"summary"`
	Findings               []Finding `json:"findings"`
	GeneralRecommendations []string  `json:"general_recommendations"`
	NotVerified            []string  `json:"not_verified"`
}

// Result é o que a tela mostra depois do envio.
type Result struct {
	Answer
	Dropped     []string `json:"dropped"`
	Level       string   `json:"level"`
	ServedModel string   `json:"served_model"`
	CostUSD     float64  `json:"cost_usd"`
	Yes         int      `json:"yes"`
	Likely      int      `json:"likely"`
	Sent        int      `json:"sent"`
	AnalysisID  int64    `json:"analysis_id"`
	Saved       bool     `json:"saved"`
}

// SessionView é o estado de uma análise como a tela recebe.
type SessionView struct {
	ID         string             `json:"id"`
	State      string             `json:"state"`
	NetworkID  string             `json:"network_id"`
	DeviceID   string             `json:"device_id"`
	DeviceName string             `json:"device_name"`
	Lang       string             `json:"lang"`
	Queries    []string           `json:"queries"`
	QueryIndex int                `json:"query_index"`
	Waiting    bool               `json:"waiting"`
	Notes      []string           `json:"notes"`
	Dossier    []string           `json:"dossier"`
	Candidates int                `json:"candidates"`
	Texts      map[string]string  `json:"texts,omitempty"`
	Costs      map[string]float64 `json:"costs,omitempty"`
	Level      string             `json:"level"`
	FixedBytes int                `json:"fixed_bytes"`
	Known      []string           `json:"known"`
	System     string             `json:"system_prompt"`
	Schema     string             `json:"schema"`
	LastText   string             `json:"last_text,omitempty"`
	SentLevel  string             `json:"sent_level,omitempty"`
	Error      string             `json:"error,omitempty"`
	Result     *Result            `json:"result,omitempty"`
}

type session struct {
	mu      sync.Mutex
	view    SessionView
	userID  string
	cands   []Candidate
	touched time.Time
	cancel  context.CancelFunc
}

// Analyzer guarda as sessões de análise.
type Analyzer struct {
	svc   *Service
	nvd   *NVD
	db    *sql.DB
	audit AuditFunc
	log   *slog.Logger
	// TCPTested: tamanho da lista TCP da sondagem, para o dossiê. Padrão
	// HomeTCPPorts (94, Apêndice A da v0.8.5, catálogo do agente).
	TCPTested int
	// KEV, se não nil, devolve a data de entrada da CVE no catálogo KEV
	// guardado no servidor (vazio = não está). Completa o que o NVD não traz.
	KEV func(cveID string) string

	mu       sync.Mutex
	sessions map[string]*session
	bg       context.Context
}

// NewAnalyzer cria o gerenciador. bg é cancelado no desligamento do servidor.
func NewAnalyzer(bg context.Context, svc *Service, nvd *NVD, audit AuditFunc, log *slog.Logger) *Analyzer {
	if log == nil {
		log = slog.Default()
	}
	return &Analyzer{svc: svc, nvd: nvd, db: svc.db, audit: audit, log: log, sessions: map[string]*session{}, bg: bg, TCPTested: 94}
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *Analyzer) now() time.Time { return a.svc.o.Now() }

// gc tira as sessões paradas. Chamado com a.mu travado.
func (a *Analyzer) gc() {
	for id, s := range a.sessions {
		s.mu.Lock()
		old := a.now().Sub(s.touched) > sessionTTL && s.view.State != StateSending && s.view.State != StateNVD
		s.mu.Unlock()
		if old {
			delete(a.sessions, id)
		}
	}
}

// Start abre uma análise e começa as buscas no NVD.
func (a *Analyzer) Start(ctx context.Context, userID, lang string, t Target) (SessionView, error) {
	if lang != "en" {
		lang = "pt"
	}
	st, err := a.svc.Settings(ctx, false)
	if err != nil {
		return SessionView{}, err
	}
	if !st.Ready() {
		return SessionView{}, ErrAIOff
	}
	level, _ := a.svc.getSetting(ctx, settingLevel)
	t.Dossier.TCPTested = a.TCPTested
	s := &session{userID: userID, touched: a.now(), view: SessionView{
		ID: newID(), State: StateNVD, NetworkID: t.NetworkID, DeviceID: t.DeviceID, DeviceName: t.DeviceName, Lang: lang,
		Queries: t.Dossier.Queries(), Notes: []string{}, Dossier: t.Dossier.Lines(lang), Level: LevelByID(level).ID,
		FixedBytes: FixedBytes(lang), System: SystemPrompt(lang), Schema: SchemaText,
	}}
	s.view.Known = t.Known // filtrado quando o texto fica pronto
	// Lista vazia sai como [] no JSON, nunca null (a tela conta os itens).
	if s.view.Queries == nil {
		s.view.Queries = []string{}
	}
	if s.view.Known == nil {
		s.view.Known = []string{}
	}
	a.mu.Lock()
	a.gc()
	if len(a.sessions) >= maxSessions {
		a.mu.Unlock()
		return SessionView{}, ErrTooManyRuns
	}
	a.sessions[s.view.ID] = s
	a.mu.Unlock()

	rctx, cancel := context.WithCancel(a.bg)
	s.cancel = cancel
	v := a.viewOf(s) // antes da goroutine, que passa a escrever na sessão
	go a.runNVD(rctx, s)
	return v, nil
}

func (a *Analyzer) viewOf(s *session) SessionView {
	v := s.view
	// slices.Clone mantém [] como [] (append em nil virava null no JSON).
	v.Queries = slices.Clone(v.Queries)
	v.Notes = slices.Clone(v.Notes)
	return v
}

func (a *Analyzer) runNVD(ctx context.Context, s *session) {
	s.mu.Lock()
	qs, lang := s.view.Queries, s.view.Lang
	s.mu.Unlock()
	seen := map[string]bool{}
	var cands []Candidate
	var notes []string
	if len(qs) == 0 {
		notes = append(notes, pick(lang, "Sem modelo nem software identificado: não houve busca no NVD.",
			"No model or software identified: no NVD search was made."))
	}
	for i, q := range qs {
		s.mu.Lock()
		s.view.QueryIndex = i
		s.mu.Unlock()
		body, cached, err := a.nvd.Search(ctx, q, func() {
			s.mu.Lock()
			s.view.Waiting = true
			s.mu.Unlock()
		})
		s.mu.Lock()
		s.view.Waiting = false
		s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf(pick(lang, `O NVD não respondeu à busca "%s" (%s).`, `The NVD did not answer the search "%s" (%s).`), q, err))
			continue
		}
		var total int
		cands, total, err = ParseNVD(body, seen, cands)
		if err != nil {
			notes = append(notes, fmt.Sprintf(pick(lang, `Resposta do NVD ilegível para a busca "%s".`, `Unreadable NVD answer for the search "%s".`), q))
			continue
		}
		n := fmt.Sprintf(pick(lang, `Busca "%s": %d resultado(s) no NVD`, `Search "%s": %d result(s) in the NVD`), q, total)
		if total > 200 {
			n += pick(lang, " (lidos os 200 primeiros)", " (first 200 read)")
		}
		if cached {
			n += pick(lang, ", do cache de 7 dias", ", from the 7-day cache")
		}
		notes = append(notes, n+".")
	}
	cands = TopCandidates(cands)
	if a.KEV != nil {
		for i := range cands {
			if cands[i].KEVAdded == "" {
				cands[i].KEVAdded = a.KEV(cands[i].ID)
			}
		}
	}
	texts := map[string]string{}
	costs := map[string]float64{}
	for _, l := range Levels {
		texts[l.ID] = UserText(l, lang, s.view.Dossier, cands)
		costs[l.ID] = EstimateUSD(l, len(texts[l.ID])+FixedBytes(lang))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cands = cands
	s.view.Notes = notes
	s.view.Candidates = len(cands)
	s.view.QueryIndex = len(qs)
	s.view.Texts = texts
	s.view.Costs = costs
	s.view.Known = KnownNotIn(s.view.Known, texts[s.view.Level])
	if s.view.Known == nil {
		s.view.Known = []string{}
	}
	s.view.State = StateReady
}

// Get devolve a sessão, se for do usuário (ou de quem administra o servidor).
func (a *Analyzer) Get(id, userID string, owner bool) (SessionView, error) {
	a.mu.Lock()
	s := a.sessions[id]
	a.mu.Unlock()
	if s == nil {
		return SessionView{}, ErrNoSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userID != userID && !owner {
		return SessionView{}, ErrNoSession
	}
	s.touched = a.now()
	return a.viewOf(s), nil
}

// Cancel encerra a sessão (fechar a janela). Um envio em andamento segue até
// o fim para o custo e a auditoria ficarem certos.
func (a *Analyzer) Cancel(id, userID string, owner bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[id]
	if s == nil {
		return
	}
	s.mu.Lock()
	ok := s.userID == userID || owner
	sending := s.view.State == StateSending
	s.mu.Unlock()
	if !ok || sending {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	delete(a.sessions, id)
}

// Send manda ao Claude o texto revisado no nível escolhido.
func (a *Analyzer) Send(ctx context.Context, id, userID string, owner bool, levelID, text string) (SessionView, error) {
	a.mu.Lock()
	s := a.sessions[id]
	a.mu.Unlock()
	if s == nil {
		return SessionView{}, ErrNoSession
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.TrimSpace(text) == "" || len(text) > maxSentBytes {
		return SessionView{}, ErrEmptyText
	}
	st, err := a.svc.Settings(ctx, false)
	if err != nil {
		return SessionView{}, err
	}
	if !st.Ready() {
		return SessionView{}, ErrAIOff
	}
	client, err := a.svc.Client(ctx)
	if err != nil {
		return SessionView{}, ErrAIOff
	}
	l := LevelByID(levelID)
	s.mu.Lock()
	if s.userID != userID && !owner {
		s.mu.Unlock()
		return SessionView{}, ErrNoSession
	}
	if s.view.State != StateReady {
		s.mu.Unlock()
		return SessionView{}, ErrNotReady
	}
	s.view.State = StateSending
	s.view.Error = ""
	s.view.LastText = text
	s.view.SentLevel = l.ID
	s.touched = a.now()
	v := a.viewOf(s)
	s.mu.Unlock()
	_ = a.svc.putSetting(ctx, settingLevel, l.ID)
	go a.runSend(s, client, l, text)
	return v, nil
}

// failText monta a mensagem de falha no idioma da sessão.
func failText(lang, msg string) string {
	return pick(lang, "A análise não foi concluída: ", "The analysis was not completed: ") + msg
}

func (a *Analyzer) runSend(s *session, client anthropic.Client, l Level, text string) {
	ctx, cancel := context.WithTimeout(a.bg, claudeTimeout)
	defer cancel()
	s.mu.Lock()
	lang, netID, devID, devName, known := s.view.Lang, s.view.NetworkID, s.view.DeviceID, s.view.DeviceName, s.view.Known
	cands, userID := s.cands, s.userID
	s.mu.Unlock()

	sent := CVEsIn(text)
	warn := PrivateDataWarning(text, known, lang)
	sum := sha256.Sum256([]byte(text))
	rec := analysisRecord{NetworkID: netID, DeviceID: devID, UserID: userID, Level: l.ID, Model: l.Model, Text: text,
		Hash: hex.EncodeToString(sum[:]), CVEsSent: len(sent), Warning: warn, Candidates: cands}

	usageID, err := a.svc.UsageStart(ctx, KindAnalysis, netID, devID, devName, l.Model, userID)
	if err != nil {
		a.log.Error("consumo da API: abrir linha", "err", err)
	}
	params := anthropic.BetaMessageNewParams{
		Model:     l.Model,
		MaxTokens: int64(l.MaxTokens),
		System:    []anthropic.BetaTextBlockParam{{Text: SystemPrompt(lang)}},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(l.Effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: json.RawMessage(SchemaText)},
		},
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(text))},
	}
	if l.Fallback {
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
	}
	resp, err := client.Beta.Messages.New(ctx, params, option.WithRequestTimeout(claudeTimeout), option.WithMaxRetries(1))
	if err != nil {
		a.finishFail(ctx, s, rec, failText(lang, apiErrorText(lang, err)))
		return
	}
	// Consumo antes de tudo: recusa e corte também são cobrados.
	served := resp.Model
	if served == "" {
		served = l.Model
	}
	rec.ServedModel = served
	rec.Cost = Cost(served, resp.Usage.InputTokens, resp.Usage.OutputTokens)
	if usageID > 0 {
		if err := a.svc.UsageAdd(ctx, usageID, served, resp.Usage.InputTokens, resp.Usage.OutputTokens); err != nil {
			a.log.Error("consumo da API: somar", "err", err)
		}
	}
	switch resp.StopReason {
	case anthropic.BetaStopReasonRefusal:
		if l.Fallback {
			a.finishFail(ctx, s, rec, failText(lang, pick(lang, "o Claude recusou esta análise (mesmo após o modelo reserva). Nada foi gravado.",
				"Claude refused this analysis (even after the fallback model). Nothing was saved.")))
		} else {
			a.finishFail(ctx, s, rec, failText(lang, pick(lang,
				"o Claude recusou esta análise no nível Rápida, que não tem modelo reserva. Nada foi gravado. Tente de novo no nível Padrão ou Profunda.",
				"Claude refused this analysis at the Quick level, which has no fallback model. Nothing was saved. Try again at the Standard or Deep level.")))
		}
		return
	case anthropic.BetaStopReasonMaxTokens:
		m := pick(lang, "a resposta foi cortada no limite de tamanho. Tente de novo", "the answer was cut at the size limit. Try again")
		if l.ID != "profunda" {
			m += pick(lang, " ou use um nível mais profundo, que tem limite maior.", " or use a deeper level, which has a larger limit.")
		} else {
			m += "."
		}
		a.finishFail(ctx, s, rec, failText(lang, m))
		return
	}
	var answer strings.Builder
	for _, b := range resp.Content {
		if b.Type == "text" {
			answer.WriteString(b.Text)
		}
	}
	var ans Answer
	if answer.Len() > maxAnswerBytes || json.Unmarshal([]byte(answer.String()), &ans) != nil {
		a.finishFail(ctx, s, rec, failText(lang, pick(lang, "o Claude não devolveu o JSON esperado.", "Claude did not return the expected JSON.")))
		return
	}
	res := filterAnswer(ans, sent, cands)
	res.Level, res.ServedModel, res.CostUSD = l.ID, served, rec.Cost
	rec.Result = &res
	if id, err := a.save(ctx, &rec); err != nil {
		a.log.Error("gravar análise", "err", err)
	} else {
		res.AnalysisID, res.Saved = id, true
	}
	a.auditSend(ctx, rec, "ok", "")
	s.mu.Lock()
	s.view.State = StateDone
	s.view.Result = &res
	s.touched = a.now()
	s.mu.Unlock()
}

// filterAnswer descarta CVE que não estava no texto enviado (o modelo não pode
// inventar IDs), ordena sim → provável → improvável e completa a nota do NVD.
func filterAnswer(ans Answer, sent map[string]bool, cands []Candidate) Result {
	byID := map[string]Candidate{}
	for _, c := range cands {
		byID[c.ID] = c
	}
	var kept []Finding
	var dropped []string
	for _, f := range ans.Findings {
		id := strings.ToUpper(strings.TrimSpace(f.CVEID))
		if !sent[id] {
			dropped = append(dropped, id)
			continue
		}
		f.CVEID = id
		f.CVSS, f.Severity, f.KEVAdded = -1, "", ""
		if c, ok := byID[id]; ok {
			f.CVSS, f.Severity, f.KEVAdded = c.Score, c.Severity, c.KEVAdded
		}
		kept = append(kept, f)
	}
	out := Result{Answer: Answer{Summary: ans.Summary, GeneralRecommendations: ans.GeneralRecommendations, NotVerified: ans.NotVerified},
		Dropped: dropped, Sent: len(sent)}
	out.Findings = []Finding{}
	if out.GeneralRecommendations == nil {
		out.GeneralRecommendations = []string{}
	}
	if out.NotVerified == nil {
		out.NotVerified = []string{}
	}
	if out.Dropped == nil {
		out.Dropped = []string{}
	}
	for _, k := range []string{"sim", "provavel", "improvavel"} {
		for _, f := range kept {
			if f.Applies != k {
				continue
			}
			out.Findings = append(out.Findings, f)
			switch k {
			case "sim":
				out.Yes++
			case "provavel":
				out.Likely++
			}
		}
	}
	if out.GeneralRecommendations == nil {
		out.GeneralRecommendations = []string{}
	}
	if out.NotVerified == nil {
		out.NotVerified = []string{}
	}
	if out.Dropped == nil {
		out.Dropped = []string{}
	}
	return out
}

func apiErrorText(lang string, err error) string {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		m := "HTTP " + strconv.Itoa(apiErr.StatusCode)
		if apiErr.Message != "" {
			m += ": " + apiErr.Message
		}
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			m += pick(lang, ". Confira a chave em Ajustes (engrenagem na barra de cima).", ". Check the key in Settings (gear in the top bar).")
		case http.StatusTooManyRequests, 529:
			m += pick(lang, ". A API está ocupada ou o limite foi atingido; tente de novo em alguns minutos.",
				". The API is busy or the limit was reached; try again in a few minutes.")
		}
		return m + "."
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return pick(lang, "o Claude não respondeu em 10 minutos.", "Claude did not answer within 10 minutes.")
	}
	return pick(lang, "sem conexão com a API (", "no connection to the API (") + err.Error() + ")."
}

func (a *Analyzer) finishFail(ctx context.Context, s *session, rec analysisRecord, msg string) {
	rec.Error = msg
	if _, err := a.save(ctx, &rec); err != nil {
		a.log.Error("gravar análise que falhou", "err", err)
	}
	a.auditSend(ctx, rec, "failed", msg)
	s.mu.Lock()
	s.view.State = StateReady
	s.view.Error = msg
	s.touched = a.now()
	s.mu.Unlock()
}

func (a *Analyzer) auditSend(ctx context.Context, rec analysisRecord, outcome, msg string) {
	if a.audit == nil {
		return
	}
	d := map[string]any{"level": rec.Level, "model": rec.Model, "served_model": rec.ServedModel, "sent_hash": rec.Hash,
		"sent_bytes": len(rec.Text), "cves_sent": rec.CVEsSent, "private_warning": rec.Warning, "cost_usd": rec.Cost, "outcome": outcome}
	if msg != "" {
		d["error"] = msg
	}
	if rec.Result != nil {
		d["applies_yes"], d["applies_likely"] = rec.Result.Yes, rec.Result.Likely
	}
	if rec.ID > 0 {
		d["analysis_id"] = rec.ID
	}
	a.audit(ctx, rec.UserID, rec.NetworkID, rec.DeviceID, d)
}
