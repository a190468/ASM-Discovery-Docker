// Package api monta as rotas HTTP do asm-server.
//
// Rotas: /healthz, GET /api/agents, o prefixo reservado /api/ e a SPA. O
// WebSocket de agentes fica num listener TLS separado (pacote agents). Auth,
// RBAC e WebSocket de UI entram nos PRs seguintes do Marco 1.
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
	// Agents lista os agentes (hub WSS). nil = nenhum agente configurado.
	Agents AgentLister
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

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, HealthResponse{
			Status:  "ok",
			Version: o.Version,
			Commit:  o.Commit,
			Time:    o.Now().UTC().Format(time.RFC3339),
		})
	})
	// Estado dos agentes. TEMPORÁRIO sem autenticação: o login e o RBAC por rede
	// chegam no PR de interface do Marco 1, que passa a proteger esta rota. Só
	// expõe metadados (id, versão, horários), nunca dados de rede.
	mux.HandleFunc("GET /api/agents", func(w http.ResponseWriter, _ *http.Request) {
		list := []agents.AgentInfo{}
		if o.Agents != nil {
			list = o.Agents.List()
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": list})
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	mux.Handle("/", spaHandler(o.UI))

	return mux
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
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
