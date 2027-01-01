// Package api monta as rotas HTTP do asm-server.
//
// Rotas públicas: /healthz, POST /api/auth/login, GET /api/auth/setup e a SPA.
// Todo o resto de /api/ exige sessão (cookie HttpOnly) e confere o papel do
// usuário na rede pedida (RBAC por rede, ARCHITECTURE.md §6.3). O WebSocket de
// agentes fica num listener TLS separado (pacote agents); o de UI é /api/ws.
package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/agents"
	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
	"github.com/a190468/asm-discovery-docker/server/internal/fwvuln"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/params"
	"github.com/a190468/asm-discovery-docker/server/internal/priority"
	"github.com/a190468/asm-discovery-docker/server/internal/vendors"
)

// Options configura o roteador.
type Options struct {
	Version string
	Commit  string
	// UI é o sistema de arquivos da SPA compilada (index.html na raiz).
	UI     fs.FS
	Logger *slog.Logger
	// Now permite fixar o relógio em testes. Padrão: time.Now.
	Now func() time.Time
	// Agents lista os agentes conectados (hub WSS). nil = nenhum agente.
	Agents AgentLister
	// Auth é o login, as sessões e a auditoria. nil = rotas protegidas
	// respondem 503 (só /healthz e a SPA funcionam).
	Auth *authz.Service
	// Inventory responde as consultas de rede, aparelhos e histórico.
	Inventory *inventory.Engine
	// Control executa o "Varrer agora". nil = 503 nessa rota.
	Control *control.Control
	// Broker distribui os avisos da UI (/api/ws). nil = sem WebSocket de UI.
	Broker *control.Broker
	// CookieSecure: "auto" (padrão: Secure quando a requisição chega por TLS
	// ou com X-Forwarded-Proto: https), "true" ou "false".
	CookieSecure string
	// TrustProxy: usar X-Forwarded-For como IP de origem (só atrás de um
	// proxy reverso que reescreve o cabeçalho).
	TrustProxy bool
	// SupportEmail aparece em Relatar problema (ASM_SUPPORT_EMAIL). Vazio =
	// a janela só mostra a versão.
	SupportEmail string
	// Vendors é a base de fabricantes (Atualizar fabricantes). nil = rotas 503.
	Vendors *vendors.Store
	// AI é a análise com Claude (chave, níveis, Consumo). nil = rotas 503.
	AI *ai.Service
	// Analyzer: Analisar aparelho com Claude (sessões, NVD). nil = rotas 503.
	Analyzer *ai.Analyzer
	// ActiveScanner: Scan ativo com Claude. nil = rotas 503.
	ActiveScanner *ai.ActiveScanner
	// Firmware: cruzamento do firmware do roteador com CVE/KEV. nil = rotas 503.
	Firmware *fwvuln.Service
	// Priority: fila de prioridades. nil = rotas 503.
	Priority *priority.Service
	// Params: tempo de inatividade e intervalo da varredura. nil = rotas 503.
	Params *params.Service
	// Pairing: "Adicionar agente" (agentes remotos). nil = listener de agentes
	// desligado; as rotas de token respondem 503.
	Pairing *PairingConfig
}

// AgentLister é a parte do hub de agentes que a API consulta.
type AgentLister interface {
	List() []agents.AgentInfo
}

// HealthResponse é o corpo de GET /healthz.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Time    string `json:"time"`
}

// NewRouter devolve o http.Handler raiz do servidor.
func NewRouter(o Options) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	a := &app{o: o}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, HealthResponse{
			Status:  "ok",
			Version: o.Version,
			Commit:  o.Commit,
			Time:    o.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("GET /api/auth/setup", a.setupStatus)
	mux.HandleFunc("POST /api/auth/login", a.sameOrigin(a.login))
	mux.HandleFunc("POST /api/auth/logout", a.sameOrigin(a.authed(a.logout)))
	mux.HandleFunc("GET /api/me", a.authed(a.me))
	mux.HandleFunc("GET /api/agents", a.authed(a.listAgents))
	mux.HandleFunc("GET /api/about", a.authed(a.about))
	mux.HandleFunc("GET /api/me/prefs", a.authed(a.prefs))
	mux.HandleFunc("PUT /api/me/prefs", a.sameOrigin(a.authed(a.setPref)))
	// Usuários e acesso: só o dono do servidor; a troca da própria senha vale para todos.
	mux.HandleFunc("POST /api/me/password", a.sameOrigin(a.authed(a.changeOwnPassword)))
	mux.HandleFunc("GET /api/audit", a.authed(a.auditLog))
	mux.HandleFunc("GET /api/audit.csv", a.authed(a.auditCSV))
	mux.HandleFunc("GET /api/users", a.authed(a.ownerOnly(a.listUsers)))
	mux.HandleFunc("POST /api/users", a.sameOrigin(a.authed(a.ownerOnly(a.createUser))))
	mux.HandleFunc("PUT /api/users/{uid}/roles", a.sameOrigin(a.authed(a.ownerOnly(a.setUserRoles))))
	mux.HandleFunc("PUT /api/users/{uid}/disabled", a.sameOrigin(a.authed(a.ownerOnly(a.setUserDisabled))))
	mux.HandleFunc("POST /api/users/{uid}/password", a.sameOrigin(a.authed(a.ownerOnly(a.resetUserPassword))))
	mux.HandleFunc("PUT /api/networks/{id}", a.sameOrigin(a.authed(a.onNetwork(authz.ActionManageNetwork, a.renameNetwork))))
	mux.HandleFunc("GET /api/networks/{id}/auto-scan", a.authed(a.onNetwork(authz.ActionViewNetwork, a.autoScan)))
	mux.HandleFunc("PUT /api/networks/{id}/auto-scan", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.setAutoScan))))
	mux.HandleFunc("GET /api/networks/{id}/events", a.authed(a.onNetwork(authz.ActionViewNetwork, a.events)))
	mux.HandleFunc("POST /api/networks/{id}/events/read", a.sameOrigin(a.authed(a.onNetwork(authz.ActionViewNetwork, a.markEventsRead))))
	mux.HandleFunc("GET /api/networks/{id}/devices", a.authed(a.onNetwork(authz.ActionViewNetwork, a.devices)))
	mux.HandleFunc("GET /api/networks/{id}/summary", a.authed(a.onNetwork(authz.ActionViewNetwork, a.summary)))
	mux.HandleFunc("GET /api/networks/{id}/session-log", a.authed(a.onNetwork(authz.ActionViewNetwork, a.sessionLog)))
	mux.HandleFunc("GET /api/networks/{id}/agents", a.authed(a.onNetwork(authz.ActionViewNetwork, a.networkAgents)))
	mux.HandleFunc("GET /api/sites", a.authed(a.listSites))
	mux.HandleFunc("POST /api/sites", a.sameOrigin(a.authed(a.createSite)))
	mux.HandleFunc("POST /api/sites/import", a.sameOriginFile(a.authed(a.importSite)))
	mux.HandleFunc("POST /api/sites/import/preview", a.sameOriginFile(a.authed(a.previewImport)))
	mux.HandleFunc("POST /api/sites/{id}/export", a.sameOrigin(a.authed(a.exportSite)))
	mux.HandleFunc("PUT /api/sites/{id}", a.sameOrigin(a.authed(a.updateSite)))
	mux.HandleFunc("PUT /api/sites/{id}/archived", a.sameOrigin(a.authed(a.archiveSite)))
	mux.HandleFunc("POST /api/sites/{id}/delete", a.sameOrigin(a.authed(a.deleteSite)))
	mux.HandleFunc("GET /api/sites/{id}/routers", a.authed(a.siteRouters))
	mux.HandleFunc("PUT /api/sites/{id}/routers/{rid}/nickname", a.sameOrigin(a.authed(a.setRouterNickname)))
	mux.HandleFunc("POST /api/sites/{id}/routers/{rid}/confirm", a.sameOrigin(a.authed(a.confirmRouter)))
	mux.HandleFunc("POST /api/sites/{id}/routers/{rid}/replace", a.sameOrigin(a.authed(a.replaceRouter)))
	mux.HandleFunc("POST /api/sites/{id}/routers/{rid}/delete", a.sameOrigin(a.authed(a.deleteRouter)))
	mux.HandleFunc("POST /api/sites/{id}/routers/{rid}/move", a.sameOrigin(a.authed(a.moveRouter)))
	mux.HandleFunc("GET /api/networks/{id}/agent-tokens", a.authed(a.onNetwork(authz.ActionManageNetwork, a.pairingInfo)))
	mux.HandleFunc("POST /api/networks/{id}/agent-tokens", a.sameOrigin(a.authed(a.onNetwork(authz.ActionManageNetwork, a.issuePairingToken))))
	mux.HandleFunc("DELETE /api/networks/{id}/agent-tokens/{tid}", a.sameOrigin(a.authed(a.onNetwork(authz.ActionManageNetwork, a.cancelPairingToken))))
	mux.HandleFunc("POST /api/networks/{id}/agents/{aid}/revoke", a.sameOrigin(a.authed(a.onNetwork(authz.ActionManageNetwork, a.revokeAgent))))
	mux.HandleFunc("POST /api/networks/{id}/scan", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.runScan))))
	mux.HandleFunc("POST /api/networks/{id}/probe", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.probeNow))))
	// Autorização da varredura: perguntada antes da primeira varredura da rede.
	mux.HandleFunc("GET /api/networks/{id}/scan-auth", a.authed(a.onNetwork(authz.ActionViewNetwork, a.scanAuth)))
	mux.HandleFunc("PUT /api/networks/{id}/scan-auth", a.sameOrigin(a.authed(a.onNetwork(authz.ActionAuthorizeScan, a.setScanAuth))))
	mux.HandleFunc("GET /api/devices/{id}/history", a.authed(a.history))
	mux.HandleFunc("GET /api/networks/{id}/router", a.authed(a.onNetwork(authz.ActionViewNetwork, a.routers)))
	mux.HandleFunc("POST /api/networks/{id}/router/check", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.checkRouter))))
	mux.HandleFunc("POST /api/networks/{id}/router/expected-dns", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.addExpectedDNS))))
	mux.HandleFunc("PUT /api/networks/{id}/router/manual", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.setRouterManual))))
	// Firmware × CVE/KEV: o técnico digita a versão; a busca só sai depois da confirmação.
	mux.HandleFunc("PUT /api/networks/{id}/router/firmware", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.setRouterFirmware))))
	mux.HandleFunc("GET /api/networks/{id}/router/vulns/preview", a.authed(a.onNetwork(authz.ActionRunScan, a.routerVulnsPreview)))
	mux.HandleFunc("POST /api/networks/{id}/router/vulns", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.routerVulnsStart))))
	// Centro de Riscos (Marco 3).
	mux.HandleFunc("GET /api/networks/{id}/indicators", a.authed(a.onNetwork(authz.ActionViewNetwork, a.indicators)))
	mux.HandleFunc("GET /api/networks/{id}/isolation", a.authed(a.onNetwork(authz.ActionViewNetwork, a.isolation)))
	mux.HandleFunc("POST /api/networks/{id}/isolation/test", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.runIsolation))))
	mux.HandleFunc("PUT /api/networks/{id}/isolation/not-applicable", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.setGuestNA))))
	mux.HandleFunc("GET /api/networks/{id}/risks", a.authed(a.onNetwork(authz.ActionViewNetwork, a.risks)))
	mux.HandleFunc("POST /api/networks/{id}/risks/check", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.checkRisks))))
	mux.HandleFunc("GET /api/networks/{id}/priorities", a.authed(a.onNetwork(authz.ActionViewNetwork, a.priorities)))
	mux.HandleFunc("POST /api/networks/{id}/priorities/refresh", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.refreshPriorities))))
	mux.HandleFunc("PUT /api/networks/{id}/risks/internet-consent",
		a.sameOrigin(a.authed(a.onNetwork(authz.ActionInternetConsent, a.setInternetConsent))))
	// Comparar com DHCP (Marco 4, PR 1): lista do roteador × aparelhos vistos.
	mux.HandleFunc("GET /api/vendors", a.authed(a.vendorsInfo))
	mux.HandleFunc("POST /api/vendors/download", a.sameOrigin(a.authed(a.vendorsGuard(a.vendorsDownload))))
	mux.HandleFunc("PUT /api/vendors/auto", a.sameOrigin(a.authed(a.vendorsGuard(a.vendorsAuto))))
	mux.HandleFunc("POST /api/vendors/import", a.sameOrigin(a.authed(a.vendorsGuard(a.vendorsImport))))
	mux.HandleFunc("POST /api/networks/{id}/export", a.sameOrigin(a.authed(a.onNetwork(authz.ActionViewNetwork, a.recordExport))))
	mux.HandleFunc("GET /api/networks/{id}/dhcp", a.authed(a.onNetwork(authz.ActionViewNetwork, a.dhcp)))
	mux.HandleFunc("POST /api/networks/{id}/dhcp/compare", a.sameOrigin(a.authed(a.onNetwork(authz.ActionRunScan, a.compareDHCP))))
	// Guia do técnico (Marco 4, PR 2).
	mux.HandleFunc("GET /api/networks/{id}/guide", a.authed(a.onNetwork(authz.ActionViewNetwork, a.guide)))
	mux.HandleFunc("PUT /api/networks/{id}/guide/skip", a.sameOrigin(a.authed(a.onNetwork(authz.ActionGuide, a.setGuideSkip))))
	mux.HandleFunc("PUT /api/networks/{id}/guide/passwords", a.sameOrigin(a.authed(a.onNetwork(authz.ActionGuide, a.setGuideMark))))
	mux.HandleFunc("POST /api/networks/{id}/guide/conclude", a.sameOrigin(a.authed(a.onNetwork(authz.ActionGuide, a.concludeGuide))))
	mux.HandleFunc("GET /api/networks/{id}/guide/runs", a.authed(a.onNetwork(authz.ActionViewNetwork, a.guideRuns)))
	mux.HandleFunc("GET /api/networks/{id}/guide/runs/{run}", a.authed(a.onNetwork(authz.ActionViewNetwork, a.guideRun)))
	mux.HandleFunc("GET /api/networks/{id}/guide/runs/{run}/report", a.authed(a.onNetwork(authz.ActionViewNetwork, a.guideReport)))
	// Aparelhos autorizados (Marco 3).
	mux.HandleFunc("GET /api/networks/{id}/approvals", a.authed(a.onNetwork(authz.ActionViewNetwork, a.approvals)))
	mux.HandleFunc("POST /api/networks/{id}/approvals/baseline", a.sameOrigin(a.authed(a.onNetwork(authz.ActionApproveDevices, a.approveAll))))
	mux.HandleFunc("POST /api/networks/{id}/merges", a.sameOrigin(a.authed(a.onNetwork(authz.ActionApproveDevices, a.merge))))
	mux.HandleFunc("POST /api/networks/{id}/merge-rejects", a.sameOrigin(a.authed(a.onNetwork(authz.ActionApproveDevices, a.rejectMerge))))
	mux.HandleFunc("POST /api/devices/{id}/approval", a.sameOrigin(a.authed(a.setApproval)))
	mux.HandleFunc("PUT /api/devices/{id}", a.sameOrigin(a.authed(a.editDevice)))
	// Análise com Claude (Marco 5, PR 1): ajustes do servidor e Consumo da API.
	mux.HandleFunc("GET /api/params", a.authed(a.paramsGuard(a.getParams)))
	mux.HandleFunc("PUT /api/params", a.sameOrigin(a.authed(a.paramsGuard(a.setParams))))
	mux.HandleFunc("GET /api/ai/settings", a.authed(a.aiGuard(a.aiSettings)))
	mux.HandleFunc("PUT /api/ai/settings", a.sameOrigin(a.authed(a.aiOwner(a.setAISettings))))
	mux.HandleFunc("PUT /api/ai/key", a.sameOrigin(a.authed(a.aiOwner(a.setAIKey))))
	mux.HandleFunc("DELETE /api/ai/key", a.sameOrigin(a.authed(a.aiOwner(a.deleteAIKey))))
	mux.HandleFunc("POST /api/ai/key/test", a.sameOrigin(a.authed(a.aiGuard(a.testAIKey))))
	mux.HandleFunc("GET /api/ai/usage", a.authed(a.aiGuard(a.aiUsage)))
	// Analisar aparelho (Marco 5, PR 2): NVD, revisão do texto e envio.
	mux.HandleFunc("POST /api/devices/{id}/analysis", a.sameOrigin(a.authed(a.analyzerGuard(a.startAnalysis))))
	mux.HandleFunc("GET /api/devices/{id}/active-scan", a.authed(a.activeGuard(a.activeScanState)))
	mux.HandleFunc("POST /api/devices/{id}/active-scan", a.sameOrigin(a.authed(a.activeGuard(a.startActiveScan))))
	mux.HandleFunc("POST /api/devices/{id}/active-scan/stop", a.sameOrigin(a.authed(a.activeGuard(a.stopActiveScan))))
	mux.HandleFunc("GET /api/devices/{id}/analyses", a.authed(a.analyzerGuard(a.deviceAnalyses)))
	mux.HandleFunc("GET /api/analyses/{aid}", a.authed(a.analyzerGuard(a.analysisRecord)))
	mux.HandleFunc("GET /api/ai/analyses/{sid}", a.authed(a.analyzerGuard(a.analysisSession)))
	mux.HandleFunc("POST /api/ai/analyses/{sid}/send", a.sameOrigin(a.authed(a.analyzerGuard(a.sendAnalysis))))
	mux.HandleFunc("DELETE /api/ai/analyses/{sid}", a.sameOrigin(a.authed(a.analyzerGuard(a.cancelAnalysis))))
	mux.HandleFunc("GET /api/ws", a.authed(a.uiWebSocket))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found")
	})
	mux.Handle("/", securityHeaders(spaHandler(o.UI)))

	return mux
}

// app guarda as dependências dos handlers.
type app struct{ o Options }

// securityHeaders aplica a política de conteúdo da SPA: só recursos do
// próprio servidor, sem iframe de terceiros.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
			"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// spaHandler serve arquivos estáticos da SPA e devolve index.html para qualquer
// rota desconhecida, para que o roteamento do lado do cliente funcione.
func spaHandler(ui fs.FS) http.Handler {
	files := http.FileServerFS(ui)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" {
			if st, err := fs.Stat(ui, name); err == nil && !st.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}

		index, err := fs.ReadFile(ui, "index.html")
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "interface web não compilada neste binário", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, "erro ao ler a interface web", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError responde {"error": code}. O código é estável (a UI traduz).
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
