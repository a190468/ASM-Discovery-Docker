package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// Analisar aparelho com Claude (Marco 5, PR 2). A tela abre uma sessão no
// servidor (busca no NVD), mostra o texto para o técnico revisar e só manda
// à Anthropic o texto aprovado, com POST .../send.

func (a *app) analyzerGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.Analyzer == nil {
			writeError(w, http.StatusServiceUnavailable, "ai_unavailable")
			return
		}
		next(w, r)
	}
}

func analysisError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ai.ErrNoSession):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ai.ErrAIOff):
		writeError(w, http.StatusConflict, "ai_off")
	case errors.Is(err, ai.ErrNotReady):
		writeError(w, http.StatusConflict, "not_ready")
	case errors.Is(err, ai.ErrEmptyText):
		writeError(w, http.StatusBadRequest, "bad_text")
	case errors.Is(err, ai.ErrTooManyRuns):
		writeError(w, http.StatusTooManyRequests, "too_many")
	default:
		return false
	}
	return true
}

// knownOf: o que identifica o aparelho na rede local. O aviso de dado
// privado procura isso no texto (KnownPrivate do original).
func knownOf(d inventory.Device) []string {
	return []string{d.IP, d.MAC, d.Hostname, strings.TrimSuffix(d.Hostname, ".local"), d.NetBIOS, d.DetectedName, d.CustomName, d.Owner}
}

// dossierOf: só o que descreve o produto.
func dossierOf(d inventory.Device, ssdp string) ai.Dossier {
	x := ai.Dossier{Type: d.Type, Vendor: d.Vendor, Model: d.Model, SSDPServer: ssdp, Services: d.Services,
		PortsChecked: d.PortsCheckedAt != "", PrivateMAC: d.PrivateMAC}
	for _, p := range d.Ports {
		if p.Proto == "udp" {
			x.OpenUDP = append(x.OpenUDP, p.Port)
		} else {
			x.OpenTCP = append(x.OpenTCP, p.Port)
		}
	}
	return x
}

// POST /api/devices/{id}/analysis {"lang":"pt"|"en"}: abre a análise e
// começa as buscas no NVD. Nada vai para a Anthropic aqui.
func (a *app) startAnalysis(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	net, ok := a.deviceOn(w, r, id, authz.ActionAnalyze)
	if !ok {
		return
	}
	var req struct {
		Lang string `json:"lang"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if !a.aiAllowed(w, r, id) {
		return
	}
	devs, err := a.o.Inventory.Devices(r.Context(), net)
	if err != nil {
		a.internal(w, "aparelhos", err)
		return
	}
	var dev *inventory.Device
	for i := range devs {
		if devs[i].ID == id {
			dev = &devs[i]
		}
	}
	if dev == nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	ssdp, err := a.o.Inventory.SSDPServer(r.Context(), id)
	if err != nil {
		a.internal(w, "SSDP do aparelho", err)
		return
	}
	name := dev.Name
	if name == "" {
		name = firstNonEmptyStr(dev.Hostname, dev.IP, dev.MAC)
	}
	v, err := a.o.Analyzer.Start(r.Context(), p.ID, req.Lang, ai.Target{NetworkID: net, DeviceID: id, DeviceName: name,
		Dossier: dossierOf(*dev, ssdp), Known: knownOf(*dev)})
	if analysisError(w, err) {
		return
	}
	if err != nil {
		a.internal(w, "abrir análise", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// GET /api/ai/analyses/{sid}: andamento da análise aberta.
func (a *app) analysisSession(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	v, err := a.o.Analyzer.Get(r.PathValue("sid"), p.ID, p.IsOwner)
	if analysisError(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /api/ai/analyses/{sid}/send {"level":"padrao","text":"..."}: manda ao
// Claude exatamente o texto revisado. O papel é conferido de novo aqui.
func (a *app) sendAnalysis(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	sid := r.PathValue("sid")
	cur, err := a.o.Analyzer.Get(sid, p.ID, p.IsOwner)
	if analysisError(w, err) {
		return
	}
	if !p.Can(cur.NetworkID, authz.ActionAnalyze) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var req struct {
		Level string `json:"level"`
		Text  string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !a.aiAllowed(w, r, cur.DeviceID) {
		return
	}
	v, err := a.o.Analyzer.Send(r.Context(), sid, p.ID, p.IsOwner, req.Level, req.Text)
	if analysisError(w, err) {
		return
	}
	if err != nil {
		a.internal(w, "enviar análise", err)
		return
	}
	writeJSON(w, http.StatusAccepted, v)
}

// DELETE /api/ai/analyses/{sid}: fechar a janela antes de enviar.
func (a *app) cancelAnalysis(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	a.o.Analyzer.Cancel(r.PathValue("sid"), p.ID, p.IsOwner)
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/devices/{id}/analyses: análises gravadas do aparelho.
func (a *app) deviceAnalyses(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.deviceOn(w, r, id, authz.ActionViewNetwork); !ok {
		return
	}
	list, err := a.o.Analyzer.DeviceAnalyses(r.Context(), id)
	if err != nil {
		a.internal(w, "análises do aparelho", err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// GET /api/analyses/{aid}: uma análise gravada, com o texto que saiu (até 90 dias).
func (a *app) analysisRecord(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	x, err := a.o.Analyzer.GetAnalysis(r.Context(), aid)
	if errors.Is(err, ai.ErrNoAnalysis) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "análise", err)
		return
	}
	if _, ok := p.Roles[x.NetworkID]; !ok && !p.IsOwner {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, x)
}
