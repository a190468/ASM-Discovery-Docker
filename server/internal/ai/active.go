package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Scan ativo (ActiveScan e ActiveScanWindow da v0.8.5, Marco 5 PR 4).
//
// O servidor conduz a conversa com o Claude: o Claude escolhe as
// verificações da lista fixa (check_port, read_banner, http_get), o agente
// da rede do cliente as executa (EXEC_ACTIVE_CHECK, sob o kill-switch e a
// política local) e o resultado volta ao Claude marcado como não confiável.
// Roda como tarefa no servidor, uma por aparelho: fechar o navegador não
// para; a tela acompanha pelo /api/ws e pode clicar em Parar.

// Limites do original.
const (
	ActiveMaxTools  = 15
	ActiveMaxTurns  = 12
	activeMaxTokens = 16000
	activeLevel     = "scan" // vuln_analyses.level
	activeKind      = "active_scan"
	activeKeep      = 2 * time.Hour // resultado fica na memória para a tela
	maxActiveRuns   = 8
	activeLogMax    = 400
)

// Estados do Scan ativo.
const (
	ActiveRunning = "running"
	ActiveDone    = "done"
	ActiveStopped = "stopped" // Parar, erro da API ou recusa do agente
)

// ActiveAllowedPorts são as 37 portas do original (ActiveScan.AllowedPorts).
var ActiveAllowedPorts = []int{21, 22, 23, 25, 53, 80, 81, 88, 110, 139, 143, 443, 445, 554, 631, 1883, 1900, 2000, 3000, 3389,
	5000, 5001, 5353, 5555, 7547, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9100, 10000, 49152, 62078}

// Erros do Scan ativo.
var (
	ErrActiveBusy      = errors.New("já há um scan ativo neste aparelho")
	ErrNotAuthorized   = errors.New("falta a declaração de autorização")
	ErrNoActiveRun     = errors.New("nenhum scan ativo neste aparelho")
	ErrActiveTooMany   = errors.New("muitos scans ativos no servidor")
	errAgentKillSwitch = errors.New("kill-switch")
)

// ActiveExecutor executa uma verificação no agente (control.Control).
type ActiveExecutor interface {
	ActiveExec(ctx context.Context, agentID string, c proto.ActiveCheck) (*proto.ActiveCheckResult, error)
}

// ActiveRejected é a recusa do agente; o executor devolve um erro que
// implementa isto (control.ErrActiveRejected).
type ActiveRejected interface {
	error
	RejectCode() (code, reason string)
}

// ActiveAuditFunc grava active_scan.start, .stop e .done.
type ActiveAuditFunc func(ctx context.Context, action, userID, networkID, deviceID string, detail map[string]any)

// ActiveTarget é o aparelho a verificar, montado pela API.
type ActiveTarget struct {
	NetworkID  string
	DeviceID   string
	DeviceName string
	IP         string
	AgentID    string
	Dossier    Dossier
}

// ActiveLine é uma linha do log ao vivo.
type ActiveLine struct {
	At   string `json:"at"`
	Kind string `json:"kind"` // sent | claude | info | error
	Text string `json:"text"`
}

// ActiveFinding é um achado do finish_report.
type ActiveFinding struct {
	Title            string `json:"title"`
	Severity         string `json:"severity"` // alta | media | baixa | info
	Evidence         string `json:"evidence"`
	PlainExplanation string `json:"plain_explanation"`
	Recommendation   string `json:"recommendation"`
}

// ActiveReport é o relatório final.
type ActiveReport struct {
	Summary     string          `json:"summary"`
	Findings    []ActiveFinding `json:"findings"`
	NotVerified []string        `json:"not_verified"`
	High        int             `json:"high"`
	Medium      int             `json:"medium"`
	Checks      int             `json:"checks"`
	ServedModel string          `json:"served_model"`
	CostUSD     float64         `json:"cost_usd"`
	AnalysisID  int64           `json:"analysis_id"`
	Saved       bool            `json:"saved"`
}

// ActiveView é o estado do Scan ativo como a tela recebe.
type ActiveView struct {
	ID         string        `json:"id"`
	State      string        `json:"state"`
	NetworkID  string        `json:"network_id"`
	DeviceID   string        `json:"device_id"`
	DeviceName string        `json:"device_name"`
	Lang       string        `json:"lang"`
	StartedAt  string        `json:"started_at"`
	Step       string        `json:"step"`
	Checks     int           `json:"checks"`
	MaxChecks  int           `json:"max_checks"`
	Turns      int           `json:"turns"`
	CostUSD    float64       `json:"cost_usd"`
	Log        []ActiveLine  `json:"log"`
	Error      string        `json:"error,omitempty"`
	Report     *ActiveReport `json:"report,omitempty"`
}

type activeRun struct {
	mu      sync.Mutex
	view    ActiveView
	userID  string
	target  ActiveTarget
	cancel  context.CancelFunc
	stopped bool // Parar
	ended   time.Time
}

// ActiveScanner guarda os scans ativos (um por aparelho).
type ActiveScanner struct {
	svc    *Service
	exec   ActiveExecutor
	audit  ActiveAuditFunc
	notify func(networkID, deviceID string)
	log    *slog.Logger
	bg     context.Context

	mu   sync.Mutex
	runs map[string]*activeRun // device_id → último scan
}

// NewActiveScanner cria o gerenciador. notify avisa a tela (evento ao vivo).
func NewActiveScanner(bg context.Context, svc *Service, exec ActiveExecutor, audit ActiveAuditFunc,
	notify func(networkID, deviceID string), log *slog.Logger) *ActiveScanner {
	if log == nil {
		log = slog.Default()
	}
	if notify == nil {
		notify = func(string, string) {}
	}
	return &ActiveScanner{svc: svc, exec: exec, audit: audit, notify: notify, log: log, bg: bg, runs: map[string]*activeRun{}}
}

func (a *ActiveScanner) now() time.Time { return a.svc.o.Now() }

// Start começa o Scan ativo. authorized é a declaração "Este aparelho é meu,
// ou o dono autorizou este scan", obrigatória.
func (a *ActiveScanner) Start(ctx context.Context, userID, lang string, authorized bool, t ActiveTarget) (ActiveView, error) {
	if lang != "en" {
		lang = "pt"
	}
	if !authorized {
		return ActiveView{}, ErrNotAuthorized
	}
	st, err := a.svc.Settings(ctx, false)
	if err != nil {
		return ActiveView{}, err
	}
	if !st.Ready() {
		return ActiveView{}, ErrAIOff
	}
	client, err := a.svc.Client(ctx)
	if err != nil {
		return ActiveView{}, ErrAIOff
	}
	a.mu.Lock()
	running := 0
	for id, r := range a.runs {
		r.mu.Lock()
		state, ended := r.view.State, r.ended
		r.mu.Unlock()
		switch {
		case state == ActiveRunning && id == t.DeviceID:
			a.mu.Unlock()
			return ActiveView{}, ErrActiveBusy
		case state == ActiveRunning:
			running++
		case a.now().Sub(ended) > activeKeep:
			delete(a.runs, id)
		}
	}
	if running >= maxActiveRuns {
		a.mu.Unlock()
		return ActiveView{}, ErrActiveTooMany
	}
	r := &activeRun{userID: userID, target: t, view: ActiveView{
		ID: newID(), State: ActiveRunning, NetworkID: t.NetworkID, DeviceID: t.DeviceID, DeviceName: t.DeviceName, Lang: lang,
		StartedAt: store.FormatTime(a.now()), MaxChecks: ActiveMaxTools, Log: []ActiveLine{},
	}}
	a.runs[t.DeviceID] = r
	a.mu.Unlock()

	rctx, cancel := context.WithCancel(a.bg)
	r.cancel = cancel
	if a.audit != nil {
		a.audit(ctx, "active_scan.start", userID, t.NetworkID, t.DeviceID, map[string]any{
			"authorized": true, "declaration": pick(lang, activeDeclarationPT, activeDeclarationEN), "agent_id": t.AgentID,
			"model": ScanModel, "scan_id": r.view.ID})
	}
	v := a.viewOf(r)
	go a.run(rctx, r, client)
	return v, nil
}

// Declaração que o técnico marca na confirmação (gravada na auditoria).
const (
	activeDeclarationPT = "Este aparelho é meu, ou o dono autorizou este scan"
	activeDeclarationEN = "This device is mine, or the owner authorized this scan"
)

func (a *ActiveScanner) viewOf(r *activeRun) ActiveView {
	v := r.view
	v.Log = slices.Clone(v.Log)
	return v
}

// Get devolve o último Scan ativo do aparelho (em andamento ou recente).
func (a *ActiveScanner) Get(deviceID string) (ActiveView, error) {
	a.mu.Lock()
	r, ok := a.runs[deviceID]
	a.mu.Unlock()
	if !ok {
		return ActiveView{}, ErrNoActiveRun
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.view.State != ActiveRunning && a.now().Sub(r.ended) > activeKeep {
		return ActiveView{}, ErrNoActiveRun
	}
	return a.viewOf(r), nil
}

// Stop interrompe o scan do aparelho (botão Parar).
func (a *ActiveScanner) Stop(ctx context.Context, deviceID, userID string) error {
	a.mu.Lock()
	r, ok := a.runs[deviceID]
	a.mu.Unlock()
	if !ok {
		return ErrNoActiveRun
	}
	r.mu.Lock()
	if r.view.State != ActiveRunning {
		r.mu.Unlock()
		return ErrNoActiveRun
	}
	r.stopped = true
	cancel := r.cancel
	r.mu.Unlock()
	if a.audit != nil {
		a.audit(ctx, "active_scan.stop", userID, r.target.NetworkID, deviceID, map[string]any{"scan_id": r.view.ID})
	}
	cancel()
	return nil
}

func (a *ActiveScanner) logLine(r *activeRun, kind, text string) {
	r.mu.Lock()
	if len(r.view.Log) < activeLogMax {
		r.view.Log = append(r.view.Log, ActiveLine{At: store.FormatTime(a.now()), Kind: kind, Text: text})
	}
	r.mu.Unlock()
	a.notify(r.target.NetworkID, r.target.DeviceID)
}

func (a *ActiveScanner) step(r *activeRun, text string) {
	r.mu.Lock()
	r.view.Step = text
	r.mu.Unlock()
	a.notify(r.target.NetworkID, r.target.DeviceID)
}

// activeTranscript é o que fica gravado: a conversa inteira enviada.
type activeTranscript struct {
	System   string                       `json:"system"`
	Model    string                       `json:"model"`
	Messages []anthropic.BetaMessageParam `json:"messages"`
}

func (a *ActiveScanner) run(ctx context.Context, r *activeRun, client anthropic.Client) {
	defer r.cancel()
	lang := r.view.Lang
	t := r.target
	usageID, err := a.svc.UsageStart(a.bg, KindScan, t.NetworkID, t.DeviceID, t.DeviceName, ScanModel, r.userID)
	if err != nil {
		a.log.Error("consumo da API: abrir linha do scan", "err", err)
	}
	first := ActiveFirstMessage(lang, t.Dossier)
	tr := activeTranscript{System: ActiveSystemPrompt(lang), Model: ScanModel,
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(first))}}
	a.logLine(r, "sent", pick(lang, "Enviado ao Claude (início):\n", "Sent to Claude (start):\n")+first)

	var cost float64
	served := ScanModel
	checks, turns := 0, 0
	sent := false // algo chegou à Anthropic (a conversa vai para a auditoria)
	fail := func(reason string) {
		a.end(r, tr, sent, served, cost, checks, nil, reason)
	}
	for {
		if ctx.Err() != nil {
			fail(pick(lang, "você clicou em Parar.", "you clicked Stop."))
			return
		}
		turns++
		if turns > ActiveMaxTurns {
			fail(pick(lang, "o Claude não concluiu dentro do limite de ", "Claude did not finish within the limit of ") +
				strconv.Itoa(ActiveMaxTurns) + pick(lang, " rodadas.", " rounds."))
			return
		}
		r.mu.Lock()
		r.view.Turns = turns
		r.mu.Unlock()
		a.step(r, pick(lang, "Rodada ", "Round ")+strconv.Itoa(turns)+
			pick(lang, ": aguardando o Claude decidir o próximo passo (", ": waiting for Claude to decide the next step (")+
			strconv.Itoa(min(checks, ActiveMaxTools))+pick(lang, " de ", " of ")+strconv.Itoa(ActiveMaxTools)+
			pick(lang, " verificações usadas)...", " checks used)..."))
		params := anthropic.BetaMessageNewParams{
			Model:        ScanModel,
			MaxTokens:    activeMaxTokens,
			System:       []anthropic.BetaTextBlockParam{{Text: tr.System}},
			Tools:        ActiveTools(lang),
			OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffortHigh},
			Messages:     tr.Messages,
			Fallbacks:    anthropic.BetaFallbacksParamOfDefault(),
			Betas:        []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		}
		sent = true
		resp, err := client.Beta.Messages.New(ctx, params, option.WithRequestTimeout(claudeTimeout), option.WithMaxRetries(1))
		if err != nil {
			if ctx.Err() != nil {
				fail(pick(lang, "você clicou em Parar.", "you clicked Stop."))
			} else {
				fail(apiErrorText(lang, err))
			}
			return
		}
		if resp.Model != "" {
			served = resp.Model
		}
		// Custo pelo modelo que respondeu (o original fixava o preço do Opus).
		cost += Cost(served, resp.Usage.InputTokens, resp.Usage.OutputTokens)
		if usageID > 0 {
			if err := a.svc.UsageAdd(a.bg, usageID, served, resp.Usage.InputTokens, resp.Usage.OutputTokens); err != nil {
				a.log.Error("consumo da API: somar scan", "err", err)
			}
		}
		r.mu.Lock()
		r.view.CostUSD = cost
		r.mu.Unlock()
		switch resp.StopReason {
		case anthropic.BetaStopReasonRefusal:
			fail(pick(lang, "o Claude recusou continuar este scan (mesmo após o modelo reserva).",
				"Claude refused to continue this scan (even after the fallback model)."))
			return
		case anthropic.BetaStopReasonMaxTokens:
			fail(pick(lang, "a resposta foi cortada no limite de tamanho.", "the answer was cut at the size limit."))
			return
		}
		// A resposta inteira (raciocínio incluso) volta na próxima rodada.
		tr.Messages = append(tr.Messages, resp.ToParam())
		var pending []anthropic.BetaContentBlockUnion
		for _, b := range resp.Content {
			switch b.Type {
			case "text":
				if s := strings.TrimSpace(b.Text); s != "" {
					a.logLine(r, "claude", "Claude: "+s)
				}
			case "tool_use":
				if b.Name == "finish_report" {
					rep, ok := parseReport(b.Input)
					if !ok {
						fail(pick(lang, "o relatório do Claude veio ilegível.", "Claude's report was unreadable."))
						return
					}
					a.end(r, tr, sent, served, cost, checks, &rep, "")
					return
				}
				pending = append(pending, b)
			}
		}
		if len(pending) == 0 {
			// Parou sem relatório: pede o relatório.
			tr.Messages = append(tr.Messages, anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(
				pick(lang, "Chame finish_report agora com o resultado.", "Call finish_report now with the result."))))
			continue
		}
		var results []anthropic.BetaContentBlockParamUnion
		for _, b := range pending {
			if ctx.Err() != nil {
				fail(pick(lang, "você clicou em Parar.", "you clicked Stop."))
				return
			}
			checks++
			r.mu.Lock()
			r.view.Checks = min(checks, ActiveMaxTools)
			r.mu.Unlock()
			var text string
			var isErr bool
			if checks > ActiveMaxTools {
				text, isErr = pick(lang, "Limite de ", "Limit of ")+strconv.Itoa(ActiveMaxTools)+
					pick(lang, " verificações atingido. Chame finish_report agora.", " checks reached. Call finish_report now."), true
			} else {
				text, isErr, err = a.runTool(ctx, r, checks, b)
				text = scrubSent(text, r.target.IP)
				if errors.Is(err, errAgentKillSwitch) {
					fail(text)
					return
				}
				if err != nil {
					if ctx.Err() != nil {
						fail(pick(lang, "você clicou em Parar.", "you clicked Stop."))
					} else {
						fail(text)
					}
					return
				}
			}
			a.logLine(r, "sent", pick(lang, "Enviado ao Claude (verificação ", "Sent to Claude (check ")+strconv.Itoa(checks)+"): "+text)
			results = append(results, anthropic.NewBetaToolResultBlock(b.ID,
				"<resultado_do_aparelho nao_confiavel>\n"+text+"\n</resultado_do_aparelho>", isErr))
		}
		tr.Messages = append(tr.Messages, anthropic.NewBetaUserMessage(results...))
	}
}

type toolInput struct {
	Port  int    `json:"port"`
	HTTPS bool   `json:"https"`
	Path  string `json:"path"`
}

// runTool executa uma ferramenta no agente. err != nil encerra o scan (o
// agente sumiu, o kill-switch está desligado ou Parar); text explica.
func (a *ActiveScanner) runTool(ctx context.Context, r *activeRun, n int, b anthropic.BetaContentBlockUnion) (string, bool, error) {
	lang, t := r.view.Lang, r.target
	var in toolInput
	if len(b.Input) == 0 || json.Unmarshal(b.Input, &in) != nil {
		return pick(lang, "Parâmetros ausentes.", "Missing parameters."), true, nil
	}
	if !slices.Contains(ActiveAllowedPorts, in.Port) {
		return pick(lang, "Porta fora da lista permitida.", "Port outside the allowed list."), true, nil
	}
	port := strconv.Itoa(in.Port)
	pref := pick(lang, "Porta ", "Port ") + port
	chk := proto.ActiveCheck{Target: t.IP, Port: in.Port}
	desc := ""
	verif := pick(lang, "Verificação ", "Check ") + strconv.Itoa(n)
	switch b.Name {
	case "check_port":
		chk.Check = proto.CheckTCPConnect
		a.step(r, verif+pick(lang, ": testando a porta ", ": testing port ")+port+"...")
	case "read_banner":
		chk.Check = proto.CheckBannerGrab
		a.step(r, verif+pick(lang, ": lendo o anúncio da porta ", ": reading the announcement on port ")+port+"...")
	case "http_get":
		if in.Path == "" {
			in.Path = "/"
		}
		if !slices.Contains(proto.ActiveHTTPPaths, in.Path) {
			return pick(lang, "Caminho fora da lista permitida.", "Path outside the allowed list."), true, nil
		}
		if in.Port == proto.ActiveRawPrintPort {
			return pick(lang, "http_get bloqueado na porta 9100 (impressão crua: a impressora imprimiria a requisição). Use check_port ou read_banner.",
				"http_get blocked on port 9100 (raw printing: the printer would print the request). Use check_port or read_banner."), true, nil
		}
		chk.Check, chk.Path, chk.HTTPS = proto.CheckHTTPGet, in.Path, in.HTTPS
		scheme := "http"
		if in.HTTPS {
			scheme = "https"
		}
		desc = scheme + pick(lang, " porta ", " port ") + port + " " + in.Path
		a.step(r, verif+pick(lang, ": abrindo ", ": opening ")+desc+"...")
	default:
		return pick(lang, "Ferramenta desconhecida.", "Unknown tool."), true, nil
	}
	res, err := a.exec.ActiveExec(ctx, t.AgentID, chk)
	if err != nil {
		var rej ActiveRejected
		if errors.As(err, &rej) {
			code, reason := rej.RejectCode()
			if code == proto.RejectKillSwitch {
				a.logLine(r, "error", pick(lang, "O agente recusou: política local (Scan ativo desligado no agente).",
					"The agent refused: local policy (active scan turned off on the agent)."))
				return pick(lang, "o agente recusou: o Scan ativo está desligado no computador do cliente (active_scan_enabled no policy.yaml).",
					"the agent refused: active scan is turned off on the customer's computer (active_scan_enabled in policy.yaml)."), true, errAgentKillSwitch
			}
			a.logLine(r, "error", pick(lang, "O agente recusou: política local (", "The agent refused: local policy (")+reason+").")
			return pick(lang, "O agente da rede recusou esta verificação pela política local (", "The network agent refused this check by local policy (") +
				reason + pick(lang, "). Escolha outra porta ou verificação.", "). Choose another port or check."), true, nil
		}
		if ctx.Err() != nil {
			return "", true, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "a tempo") {
			return pref + pick(lang, ": o agente não respondeu a tempo.", ": the agent did not answer in time."), true, nil
		}
		return pick(lang, "sem contato com o agente da rede (", "no contact with the network agent (") + err.Error() + ").", true, err
	}
	return activeText(lang, pref, desc, res), false, nil
}

// activeText escreve o resultado como o original (BannerText, SocketEvent,
// DeviceHTTPDone). O texto já veio limpo do agente.
// Segunda barreira: o agente já limpa o que vem do aparelho, mas mensagens de
// erro e recusas também vão ao Claude. Nada que pareça IP ou MAC sai daqui.
var (
	reSentMAC  = regexp.MustCompile(`\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\b`)
	reSentIPv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
)

func scrubSent(text, ip string) string {
	if ip != "" {
		text = strings.ReplaceAll(text, ip, "[IP]")
	}
	text = reSentMAC.ReplaceAllString(text, "[MAC]")
	return reSentIPv4.ReplaceAllString(text, "[IP]")
}

func activeText(lang, pref, desc string, res *proto.ActiveCheckResult) string {
	cut := func(s string) string {
		if res.Truncated {
			return s + " [...cortado]"
		}
		return s
	}
	switch res.Check {
	case proto.CheckTCPConnect:
		switch res.State {
		case proto.ActiveOpen:
			return pref + pick(lang, ": ABERTA (aceitou conexão).", ": OPEN (accepted the connection).")
		case proto.ActiveClosed:
			return pref + pick(lang, ": fechada (recusou a conexão, ", ": closed (refused the connection, ") + res.Error + ")."
		case proto.ActiveNoResponse:
			return pref + pick(lang, ": sem resposta em 2,5 s (filtrada ou aparelho dormindo).", ": no response in 2.5 s (filtered or device asleep).")
		}
	case proto.CheckBannerGrab:
		switch res.State {
		case proto.ActiveBanner:
			if res.Banner == "" {
				return pref + pick(lang, ": conectou, mas o serviço não mandou nada em 3 s.", ": connected, but the service sent nothing in 3 s.")
			}
			return pref + pick(lang, ", anúncio do serviço:", ", service announcement:") + "\n" + cut(res.Banner)
		case proto.ActiveNoResponse:
			return pref + pick(lang, ": sem resposta em 3,5 s.", ": no response in 3.5 s.")
		}
	case proto.CheckHTTPGet:
		if res.State == proto.ActiveHTTP {
			l := []string{desc + ": HTTP " + strconv.Itoa(res.Status)}
			for _, h := range []string{"Server", "WWW-Authenticate", "X-Powered-By", "Content-Type", "Location"} {
				if v := res.Headers[h]; v != "" {
					l = append(l, h+": "+v)
				}
			}
			if res.Title != "" {
				l = append(l, pick(lang, "Título: ", "Title: ")+res.Title)
			}
			l = append(l, pick(lang, "Começo da resposta:", "Start of the response:")+"\n"+cut(res.Body))
			return strings.Join(l, "\n")
		}
		return desc + pick(lang, ": sem resposta (", ": no response (") + res.Error + ")."
	}
	return pref + pick(lang, ": sem conexão (", ": no connection (") + res.Error + ")."
}

var severityOrder = []string{"alta", "media", "baixa", "info"}

func parseReport(raw json.RawMessage) (ActiveReport, bool) {
	var in struct {
		Summary     string          `json:"summary"`
		Findings    []ActiveFinding `json:"findings"`
		NotVerified []string        `json:"not_verified"`
	}
	if len(raw) == 0 || len(raw) > maxAnswerBytes || json.Unmarshal(raw, &in) != nil {
		return ActiveReport{}, false
	}
	rep := ActiveReport{Summary: in.Summary, Findings: []ActiveFinding{}, NotVerified: in.NotVerified}
	if rep.NotVerified == nil {
		rep.NotVerified = []string{}
	}
	for _, sev := range severityOrder {
		for _, f := range in.Findings {
			if f.Severity != sev {
				continue
			}
			rep.Findings = append(rep.Findings, f)
			switch sev {
			case "alta":
				rep.High++
			case "media":
				rep.Medium++
			}
		}
	}
	return rep, true
}

// ActiveHistoryValue é o new_value do evento active_scan: "altas médias verificações".
func ActiveHistoryValue(high, medium, checks int) string {
	return fmt.Sprintf("%d %d %d", high, medium, checks)
}

// end encerra o scan: grava (se algo chegou à Anthropic), audita e avisa.
// rep nil = interrompido (reason); nada vai para o histórico do aparelho.
func (a *ActiveScanner) end(r *activeRun, tr activeTranscript, sent bool, served string, cost float64, checks int, rep *ActiveReport, reason string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(a.bg), 30*time.Second)
	defer cancel()
	lang, t := r.view.Lang, r.target
	checks = min(checks, ActiveMaxTools)
	var id int64
	saved := false
	if sent {
		b, _ := json.Marshal(tr)
		var err error
		id, err = a.saveActive(ctx, r, string(b), served, cost, checks, rep, reason)
		if err != nil {
			a.log.Error("gravar scan ativo", "err", err)
		} else {
			saved = true
		}
	}
	detail := map[string]any{"scan_id": r.view.ID, "checks": checks, "served_model": served, "cost_usd": cost}
	if id > 0 {
		detail["analysis_id"] = id
	}
	r.mu.Lock()
	r.view.Checks, r.view.CostUSD = checks, cost
	r.ended = a.now()
	if rep != nil {
		rep.Checks, rep.ServedModel, rep.CostUSD, rep.AnalysisID, rep.Saved = checks, served, cost, id, saved
		r.view.State, r.view.Report = ActiveDone, rep
		if saved {
			r.view.Step = pick(lang, "Scan concluído e gravado no histórico do aparelho (origem Análise).",
				"Scan finished and saved to the device history (source Analysis).")
		} else {
			r.view.Step = pick(lang, "Scan concluído, mas não consegui gravar no banco.", "Scan finished, but I could not save it to the database.")
		}
		detail["outcome"], detail["high"], detail["medium"], detail["findings"] = "ok", rep.High, rep.Medium, len(rep.Findings)
	} else {
		r.view.State, r.view.Error = ActiveStopped, reason
		r.view.Step = pick(lang, "Scan interrompido: ", "Scan interrupted: ") + reason
		detail["outcome"], detail["error"] = "stopped", reason
		if r.stopped {
			detail["outcome"] = "stopped_by_user"
		}
	}
	r.mu.Unlock()
	if rep != nil {
		l := []string{pick(lang, "RESULTADO: ", "RESULT: ") + rep.Summary}
		if len(rep.NotVerified) > 0 {
			l = append(l, pick(lang, "O que não deu para confirmar:", "What could not be confirmed:"))
			for _, s := range rep.NotVerified {
				l = append(l, "• "+s)
			}
		}
		l = append(l, fmt.Sprintf(pick(lang, "Verificações feitas: %d. Modelo: %s. Custo estimado pelos tokens: US$ %.2f.",
			"Checks done: %d. Model: %s. Cost estimated from the tokens: US$ %.2f."), checks, served, cost))
		a.logLine(r, "info", strings.Join(l, "\n"))
	} else {
		a.logLine(r, "error", pick(lang, "Interrompido: ", "Interrupted: ")+reason+
			pick(lang, " Nada foi gravado no histórico.", " Nothing was saved to the history."))
	}
	if a.audit != nil {
		a.audit(ctx, "active_scan.done", r.userID, t.NetworkID, t.DeviceID, detail)
	}
}

// saveActive grava em vuln_analyses (level "scan", texto = conversa inteira)
// e, se terminou com relatório, o evento active_scan no histórico.
func (a *ActiveScanner) saveActive(ctx context.Context, r *activeRun, text, served string, cost float64, checks int,
	rep *ActiveReport, reason string) (int64, error) {
	t := r.target
	sum := sha256.Sum256([]byte(text))
	now := store.FormatTime(a.now())
	status := "failed"
	var result any
	summary := ""
	high, medium := 0, 0
	if rep != nil {
		status = "ok"
		b, err := json.Marshal(rep)
		if err != nil {
			return 0, err
		}
		result, summary, high, medium = string(b), rep.Summary, rep.High, rep.Medium
	}
	tx, err := a.svc.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO vuln_analyses (network_id, device_id, analyzed_at, user_id, level, model, served_model,
		status, error, candidates_json, result_json, summary, applies_yes, applies_likely, cves_sent, sent_text, sent_hash, sent_bytes,
		private_warning, cost_usd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
		t.NetworkID, t.DeviceID, now, nullStr(r.userID), activeLevel, ScanModel, served, status, nullStr(reason),
		result, summary, high, medium, checks, text, hex.EncodeToString(sum[:]), len(text), cost)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if rep != nil {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_history (device_id, created_at, observed_at, origin, kind, new_value, ref)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, t.DeviceID, now, now, historyOrigin, activeKind,
			ActiveHistoryValue(high, medium, checks), fmt.Sprint(id)); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}
