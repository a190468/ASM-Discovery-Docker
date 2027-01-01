package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// Gerenciar locais (Marco 2, PR 2). As rotas /api/sites valem também para
// locais arquivados, então conferem o papel direto no banco (SiteRole) em vez
// do RBAC da sessão, que só carrega os locais ativos.

// Tamanhos máximos da ficha do local.
const (
	siteNameMax    = 64
	siteContactMax = 200
	siteAddressMax = 200
	siteNotesMax   = 2000
)

// SitesResponse é o corpo de GET /api/sites.
type SitesResponse struct {
	Sites []inventory.Site `json:"sites"`
	// CanCreate: só o owner cria locais.
	CanCreate bool `json:"can_create"`
}

// siteRole devolve o papel do usuário no local {id}; escreve 404 e devolve
// "" se ele não tem papel lá.
func (a *app) siteRole(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := principalFrom(r.Context())
	role, err := a.o.Inventory.SiteRole(r.Context(), p.ID, r.PathValue("id"))
	if err != nil {
		a.internal(w, "papel no local", err)
		return "", false
	}
	if role == "" {
		writeError(w, http.StatusNotFound, "not_found")
		return "", false
	}
	return role, true
}

// siteAdmin exige papel admin no local {id} (404 sem papel, 403 sem admin).
func (a *app) siteAdmin(w http.ResponseWriter, r *http.Request) bool {
	role, ok := a.siteRole(w, r)
	if !ok {
		return false
	}
	if !authz.Role(role).Allows(authz.ActionManageNetwork) {
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

func (a *app) listSites(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	sites, err := a.o.Inventory.Sites(r.Context(), p.ID)
	if err != nil {
		a.internal(w, "listar locais", err)
		return
	}
	writeJSON(w, http.StatusOK, SitesResponse{Sites: sites, CanCreate: p.IsOwner})
}

func validSiteName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && utf8.RuneCountInString(s) <= siteNameMax
}

// createSite: POST /api/sites {"name": "..."}. Só o owner.
func (a *app) createSite(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !p.IsOwner {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	name, ok := validSiteName(body.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	id, err := a.o.Inventory.CreateSite(r.Context(), name)
	if err != nil {
		a.internal(w, "criar local", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "network.created",
		TargetType: "network", TargetID: id, SourceIP: a.clientIP(r), Detail: map[string]any{"name": name}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "name": name})
}

// maxNetworkImport limita o arquivo de Importar rede (compactado).
const maxNetworkImport = 100 << 20

// exportSite: POST /api/sites/{id}/export baixa o arquivo da rede. Só admin
// do local: o arquivo leva a ficha do cliente, que o técnico não edita. POST
// porque grava na auditoria.
func (a *app) exportSite(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	h, data, err := a.o.Inventory.ExportNetwork(r.Context(), id)
	if err != nil {
		a.internal(w, "exportar rede", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "network.exported",
		TargetType: "network", TargetID: id, SourceIP: a.clientIP(r), Detail: map[string]any{"name": h.Network.Name, "bytes": len(data)}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

// readNetworkFile lê o arquivo inteiro antes da transação: o banco tem uma
// conexão só. Escreve o erro e devolve false se não deu.
func readNetworkFile(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxNetworkImport))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large")
		return nil, false
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request")
		return nil, false
	}
	return data, true
}

// badNetworkFile responde 422 quando o problema é o arquivo.
func (a *app) badNetworkFile(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, inventory.ErrNewerExport):
		writeError(w, http.StatusUnprocessableEntity, "newer_file")
	case errors.Is(err, inventory.ErrBadExport):
		a.o.Logger.Warn("importar rede", "err", err)
		writeError(w, http.StatusUnprocessableEntity, "bad_file")
	default:
		return false
	}
	return true
}

// previewImport: POST /api/sites/import/preview com o arquivo no corpo. Diz
// quais faixas vieram, para escolher as que entram. Não grava nada.
func (a *app) previewImport(w http.ResponseWriter, r *http.Request) {
	if !principalFrom(r.Context()).IsOwner {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	data, ok := readNetworkFile(w, r)
	if !ok {
		return
	}
	out, err := inventory.PreviewImport(bytes.NewReader(data))
	if a.badNetworkFile(w, err) {
		return
	}
	if err != nil {
		a.internal(w, "ler arquivo de rede", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// importSite: POST /api/sites/import?name=...&duplicate=1&router=... com o
// arquivo no corpo. router repete, um por faixa escolhida; sem ele, todas. Cria um local novo; só o owner, como em createSite.
func (a *app) importSite(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !p.IsOwner {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	name := r.URL.Query().Get("name")
	if strings.TrimSpace(name) != "" {
		var ok bool
		if name, ok = validSiteName(name); !ok {
			writeError(w, http.StatusBadRequest, "bad_name")
			return
		}
	}
	data, ok := readNetworkFile(w, r)
	if !ok {
		return
	}
	res, err := a.o.Inventory.ImportNetwork(r.Context(), bytes.NewReader(data), name, r.URL.Query().Get("duplicate") == "1", r.URL.Query()["router"]...)
	var already *inventory.AlreadyImportedError
	switch {
	case errors.As(err, &already):
		// O owner tem papel em todos os locais: pode ver o nome.
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already_imported", "id": already.ID, "name": already.Name})
		return
	case errors.Is(err, inventory.ErrNoRouters):
		writeError(w, http.StatusBadRequest, "no_routers")
		return
	case a.badNetworkFile(w, err):
		return
	case err != nil:
		a.internal(w, "importar rede", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: res.ID, Action: "network.imported",
		TargetType: "network", TargetID: res.ID, SourceIP: a.clientIP(r),
		Detail: map[string]any{"name": res.Name, "exported_at": res.ExportedAt, "devices": res.Devices}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// updateSite: PUT /api/sites/{id} com a ficha inteira. Só admin do local.
func (a *app) updateSite(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	var d inventory.SiteDetails
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&d); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	var ok bool
	if d.Name, ok = validSiteName(d.Name); !ok {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	d.Contact, d.Address = strings.TrimSpace(d.Contact), strings.TrimSpace(d.Address)
	if utf8.RuneCountInString(d.Contact) > siteContactMax || utf8.RuneCountInString(d.Address) > siteAddressMax ||
		utf8.RuneCountInString(d.Notes) > siteNotesMax {
		writeError(w, http.StatusBadRequest, "too_long")
		return
	}
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	old, err := a.o.Inventory.UpdateSite(r.Context(), id, d)
	if err != nil {
		a.internal(w, "gravar local", err)
		return
	}
	changed := map[string]any{}
	if old.Name != d.Name {
		changed["name"] = map[string]string{"from": old.Name, "to": d.Name}
	}
	for k, v := range map[string][2]string{"contact": {old.Contact, d.Contact}, "address": {old.Address, d.Address}, "notes": {old.Notes, d.Notes}} {
		if v[0] != v[1] {
			changed[k] = true // só o fato: contato e notas podem ter dados pessoais
		}
	}
	if len(changed) > 0 {
		if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "network.update",
			TargetType: "network", TargetID: id, SourceIP: a.clientIP(r), Detail: changed}); err != nil {
			a.internal(w, "auditoria", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": d.Name})
}

// archiveSite: PUT /api/sites/{id}/archived {"archived": true|false}.
func (a *app) archiveSite(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	var body struct {
		Archived *bool `json:"archived"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil || body.Archived == nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	err := a.o.Inventory.ArchiveSite(r.Context(), p.ID, id, *body.Archived)
	if errors.Is(err, inventory.ErrLastSite) {
		writeError(w, http.StatusConflict, "last_site")
		return
	}
	if err != nil {
		a.internal(w, "arquivar local", err)
		return
	}
	action := "network.archived"
	if !*body.Archived {
		action = "network.unarchived"
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: action,
		TargetType: "network", TargetID: id, SourceIP: a.clientIP(r)}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "archived": *body.Archived})
}

// deleteSite: POST /api/sites/{id}/delete {"name": "..."} apaga a rede de vez.
// Só o owner, com o nome da rede digitado. Não tem volta.
func (a *app) deleteSite(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if _, ok := a.siteRole(w, r); !ok {
		return
	}
	if !p.IsOwner {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	id := r.PathValue("id")
	res, err := a.o.Inventory.DeleteSite(r.Context(), p.ID, id, body.Name)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrNameMismatch):
		writeError(w, http.StatusBadRequest, "name_mismatch")
		return
	case errors.Is(err, inventory.ErrMainSite):
		writeError(w, http.StatusConflict, "main_site")
		return
	case errors.Is(err, inventory.ErrSiteHasAgents):
		writeError(w, http.StatusConflict, "has_agents")
		return
	case errors.Is(err, inventory.ErrLastSite):
		writeError(w, http.StatusConflict, "last_site")
		return
	case err != nil:
		a.internal(w, "excluir rede", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "network.deleted",
		TargetType: "network", TargetID: id, SourceIP: a.clientIP(r),
		Detail: map[string]any{"name": res.Name, "routers": res.Routers, "devices": res.Devices, "events": res.Events}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// deleteRouter: POST /api/sites/{id}/routers/{rid}/delete remove uma faixa da
// rede de vez, com os aparelhos dela. Só o owner, como em deleteSite.
func (a *app) deleteRouter(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if _, ok := a.siteRole(w, r); !ok {
		return
	}
	if !p.IsOwner {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	id, rid := r.PathValue("id"), r.PathValue("rid")
	res, err := a.o.Inventory.DeleteRouter(r.Context(), id, rid)
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrRouterInUse):
		writeError(w, http.StatusConflict, "router_in_use")
		return
	case err != nil:
		a.internal(w, "remover faixa", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "router.deleted",
		TargetType: "router", TargetID: rid, SourceIP: a.clientIP(r),
		Detail: map[string]any{"name": res.Name, "devices": res.Devices, "events": res.Events}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// siteRouters: GET /api/sites/{id}/routers. Qualquer papel no local.
func (a *app) siteRouters(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.siteRole(w, r); !ok {
		return
	}
	list, err := a.o.Inventory.SiteRouters(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internal(w, "roteadores do local", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routers": list})
}

// setRouterNickname: PUT /api/sites/{id}/routers/{rid}/nickname {"nickname": "..."}.
func (a *app) setRouterNickname(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	var body struct {
		Nickname string `json:"nickname"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	nick := strings.TrimSpace(body.Nickname)
	if utf8.RuneCountInString(nick) > siteNameMax {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}
	p := principalFrom(r.Context())
	id, rid := r.PathValue("id"), r.PathValue("rid")
	old, err := a.o.Inventory.SetRouterNickname(r.Context(), id, rid, nick)
	if errors.Is(err, inventory.ErrRouterNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "apelido do roteador", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "router.nickname",
		TargetType: "router", TargetID: rid, SourceIP: a.clientIP(r), Detail: map[string]any{"from": old, "to": nick}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": rid, "nickname": nick})
}

// POST /api/sites/{id}/routers/{rid}/confirm: "É um roteador novo".
func (a *app) confirmRouter(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	p := principalFrom(r.Context())
	id, rid := r.PathValue("id"), r.PathValue("rid")
	err := a.o.Inventory.ConfirmRouter(r.Context(), id, rid)
	if errors.Is(err, inventory.ErrRouterNotFound) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internal(w, "confirmar roteador", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "router.confirmed",
		TargetType: "router", TargetID: rid, SourceIP: a.clientIP(r)}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": rid})
}

// POST /api/sites/{id}/routers/{rid}/replace {"old_router_id"}: o roteador
// {rid} substituiu old_router_id, do mesmo local; o antigo fica com tudo.
func (a *app) replaceRouter(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	var body struct {
		OldRouterID string `json:"old_router_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.OldRouterID == "" {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	p := principalFrom(r.Context())
	id, rid := r.PathValue("id"), r.PathValue("rid")
	res, err := a.o.Inventory.ReplaceRouter(r.Context(), id, rid, body.OldRouterID)
	switch {
	case errors.Is(err, inventory.ErrRouterNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, inventory.ErrConflict):
		writeError(w, http.StatusConflict, "same_router")
		return
	case err != nil:
		a.internal(w, "roteador substituído", err)
		return
	}
	if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: id, Action: "router.replaced",
		TargetType: "router", TargetID: body.OldRouterID, SourceIP: a.clientIP(r),
		Detail: map[string]any{"new_router_id": rid, "old_key": res.OldKey, "new_key": res.NewKey, "merged": res.Merged, "moved": res.Moved}}); err != nil {
		a.internal(w, "auditoria", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": body.OldRouterID, "merged": res.Merged, "moved": res.Moved})
}

// POST /api/sites/{id}/routers/{rid}/move {"network_id"}: "Mover para outra
// rede". Exige admin nos dois locais.
func (a *app) moveRouter(w http.ResponseWriter, r *http.Request) {
	if !a.siteAdmin(w, r) {
		return
	}
	var body struct {
		NetworkID string `json:"network_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.NetworkID == "" {
		writeError(w, http.StatusBadRequest, "bad_json")
		return
	}
	p := principalFrom(r.Context())
	id, rid := r.PathValue("id"), r.PathValue("rid")
	role, err := a.o.Inventory.SiteRole(r.Context(), p.ID, body.NetworkID)
	if err != nil {
		a.internal(w, "papel no local de destino", err)
		return
	}
	if role == "" {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if !authz.Role(role).Allows(authz.ActionManageNetwork) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	name, err := a.o.Inventory.MoveRouter(r.Context(), id, rid, body.NetworkID)
	switch {
	case errors.Is(err, inventory.ErrSameNetwork):
		writeError(w, http.StatusConflict, "same_network")
		return
	case errors.Is(err, inventory.ErrRouterExists):
		writeError(w, http.StatusConflict, "router_exists")
		return
	case errors.Is(err, inventory.ErrRouterNotFound), errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.internal(w, "mover roteador", err)
		return
	}
	for _, net := range []string{id, body.NetworkID} {
		if err := a.o.Auth.Audit(r.Context(), authz.Entry{ActorUserID: p.ID, NetworkID: net, Action: "router.moved",
			TargetType: "router", TargetID: rid, SourceIP: a.clientIP(r),
			Detail: map[string]any{"name": name, "from": id, "to": body.NetworkID}}); err != nil {
			a.internal(w, "auditoria", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": rid, "network_id": body.NetworkID})
}
