package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
)

// Rotas dos botões da barra superior (TopBarView da v0.8.5): o sino com os
// eventos da rede, a fonte e o tamanho do texto (preferências do usuário) e
// a janela Sobre / Relatar problema.

// uiPrefKey: chaves que a interface pode gravar por PUT /api/me/prefs. A
// marca de leitura dos eventos tem rota própria.
var uiPrefKey = regexp.MustCompile(`^ui\.(font|zoom|events_help|router_help|indicators_help|guest_help|guide_help|guide_step|csv_format|network)$`)

// lastNetworkPref: última rede escolhida no seletor; volta em MeResponse.
const lastNetworkPref = "ui.network"

const maxPrefValue = 64

func readUntilKey(networkID string) string { return "events.read_until." + networkID }

// prefs: GET /api/me/prefs.
func (a *app) prefs(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	all, err := a.o.Auth.Prefs(r.Context(), p.ID)
	if err != nil {
		a.internal(w, "ler preferências", err)
		return
	}
	ui := map[string]string{}
	for k, v := range all {
		if uiPrefKey.MatchString(k) {
			ui[k] = v
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"prefs": ui})
}

// setPref: PUT /api/me/prefs {"key": "ui.zoom", "value": "110"}. Valor vazio
// volta ao padrão.
func (a *app) setPref(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var body struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	if !uiPrefKey.MatchString(body.Key) || len(body.Value) > maxPrefValue {
		writeError(w, http.StatusBadRequest, "bad_pref")
		return
	}
	if err := a.o.Auth.SetPref(r.Context(), p.ID, body.Key, body.Value); err != nil {
		a.internal(w, "gravar preferência", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// EventLine é uma linha do painel de eventos (sino).
type EventLine struct {
	HistoryLine
	Unread bool `json:"unread"`
}

// EventGroup junta as linhas de um aparelho, como o EventTimelineView.
type EventGroup struct {
	DeviceID string      `json:"device_id"`
	Name     string      `json:"name"`
	IP       string      `json:"ip"`
	MAC      string      `json:"mac"`
	Absent   bool        `json:"absent"`
	Unread   int         `json:"unread"`
	Lines    []EventLine `json:"lines"`
	latest   time.Time
}

// events: GET /api/networks/{id}/events?period=24h|7d. Na primeira vez o
// que já existe conta como lido (regra do original, senão a 1ª varredura
// vira dezenas de avisos).
func (a *app) events(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	net := r.PathValue("id")
	period := 24 * time.Hour
	switch r.URL.Query().Get("period") {
	case "", "24h":
	case "7d":
		period = 7 * 24 * time.Hour
	default:
		writeError(w, http.StatusBadRequest, "bad_period")
		return
	}
	now := a.o.Now()
	readUntil, err := a.readUntil(r, p, net, now)
	if err != nil {
		a.internal(w, "marca de leitura", err)
		return
	}
	devs, err := a.o.Inventory.Devices(ctx, net)
	if err != nil {
		a.internal(w, "listar aparelhos", err)
		return
	}
	since := now.Add(-period)
	groups := []EventGroup{}
	unread := 0
	var newest time.Time
	for _, d := range devs {
		lines, err := a.o.Inventory.Timeline(ctx, d.ID, since)
		if err != nil {
			a.internal(w, "linha do tempo", err)
			return
		}
		if len(lines) == 0 {
			continue
		}
		name := d.Name
		if name == "" {
			name = d.Hostname
		}
		if name == "" {
			name = d.IP
		}
		g := EventGroup{DeviceID: d.ID, Name: name, IP: d.IP, MAC: d.MAC, Absent: d.State == "absent"}
		for i := len(lines) - 1; i >= 0; i-- {
			l := lines[i]
			u := l.At.After(readUntil)
			if u {
				g.Unread++
			}
			if l.At.After(g.latest) {
				g.latest = l.At
			}
			g.Lines = append(g.Lines, EventLine{
				HistoryLine: HistoryLine{At: l.At.UTC().Format(time.RFC3339), Kind: l.Kind, Yellow: l.Yellow, Text: l.Text, Hint: l.Hint},
				Unread:      u,
			})
		}
		unread += g.Unread
		if g.latest.After(newest) {
			newest = g.latest
		}
		groups = append(groups, g)
	}
	// Aparelho com o evento mais recente primeiro.
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].latest.After(groups[j].latest) })
	resp := map[string]any{"groups": groups, "unread": unread, "read_until": readUntil.UTC().Format(time.RFC3339)}
	if !newest.IsZero() {
		resp["newest"] = newest.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) readUntil(r *http.Request, p *authz.Principal, net string, now time.Time) (time.Time, error) {
	prefs, err := a.o.Auth.Prefs(r.Context(), p.ID)
	if err != nil {
		return time.Time{}, err
	}
	if v, ok := prefs[readUntilKey(net)]; ok {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t, nil
		}
	}
	return now, a.o.Auth.SetPref(r.Context(), p.ID, readUntilKey(net), now.UTC().Format(time.RFC3339Nano))
}

// markEventsRead: POST /api/networks/{id}/events/read {"until": RFC3339}.
// Tudo até "until" (o evento mais novo que a tela mostrou) passa a contar
// como lido; a marca nunca volta para trás.
func (a *app) markEventsRead(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	net := r.PathValue("id")
	var body struct {
		Until string `json:"until"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	until, err := time.Parse(time.RFC3339, body.Until)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_until")
		return
	}
	now := a.o.Now()
	if until.After(now) {
		until = now
	}
	cur, err := a.readUntil(r, p, net, now)
	if err != nil {
		a.internal(w, "marca de leitura", err)
		return
	}
	if until.After(cur) {
		if err := a.o.Auth.SetPref(r.Context(), p.ID, readUntilKey(net), until.UTC().Format(time.RFC3339Nano)); err != nil {
			a.internal(w, "gravar marca de leitura", err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// AboutResponse é o corpo de GET /api/about (janelas Sobre e Relatar problema).
type AboutResponse struct {
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	SchemaVersion int    `json:"schema_version"`
	SupportEmail  string `json:"support_email,omitempty"`
}

func (a *app) about(w http.ResponseWriter, r *http.Request) {
	v, err := a.o.Inventory.SchemaVersion(r.Context())
	if err != nil {
		a.internal(w, "versão do banco", err)
		return
	}
	writeJSON(w, http.StatusOK, AboutResponse{Version: a.o.Version, Commit: a.o.Commit, SchemaVersion: v, SupportEmail: a.o.SupportEmail})
}

// autoScan: GET /api/networks/{id}/auto-scan → {"enabled": bool}.
func (a *app) autoScan(w http.ResponseWriter, r *http.Request) {
	on, err := a.o.Inventory.AutoScan(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "ler varredura automática", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": on})
}

// setAutoScan: PUT /api/networks/{id}/auto-scan {"enabled": bool}. Vale para
// a rede (quem varre é o agente dela), fica na auditoria e chega aos agentes
// conectados numa POLICY nova.
func (a *app) setAutoScan(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	net := r.PathValue("id")
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	var err error
	if a.o.Control != nil {
		err = a.o.Control.SetAutoScan(r.Context(), net, *body.Enabled)
	} else {
		err = a.o.Inventory.SetAutoScan(r.Context(), net, *body.Enabled)
	}
	if err != nil {
		a.internal(w, "gravar varredura automática", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "network.auto_scan",
		TargetType: "network", TargetID: net, SourceIP: a.clientIP(r), Detail: map[string]any{"enabled": *body.Enabled}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": *body.Enabled})
}

// renameNetwork: PUT /api/networks/{id} {"name": "..."}. Só admin da rede;
// nome de 1 a 64 caracteres, sem espaços nas pontas.
func (a *app) renameNetwork(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	net := r.PathValue("id")
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	old, err := a.o.Inventory.RenameNetwork(r.Context(), net, name)
	if err != nil {
		a.internal(w, "renomear rede", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "network.rename",
		TargetType: "network", TargetID: net, SourceIP: a.clientIP(r), Detail: map[string]any{"from": old, "to": name}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": net, "name": name})
}
