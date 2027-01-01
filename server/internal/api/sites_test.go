package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// Gerenciar locais: o owner cria o local e já é admin dele; a ficha grava,
// arquivar tira o local do /api/me sem apagar nada e desarquivar devolve.
func TestSitesCreateEditArchive(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	c := env.login("admin", adminPass)

	rec := env.do(http.MethodPost, "/api/sites", `{"name":"  Padaria Sol  "}`, withCookie(c))
	if rec.Code != http.StatusCreated {
		t.Fatalf("criar: %d %s", rec.Code, rec.Body.String())
	}
	id := decode[map[string]string](t, rec)["id"]
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	found := false
	for _, n := range me.Networks {
		found = found || (n.ID == id && n.Name == "Padaria Sol" && n.Role == "admin")
	}
	if !found {
		t.Fatalf("local novo fora do /api/me: %+v", me.Networks)
	}

	body := `{"name":"Padaria Sol","contact":"Ana (41) 9999-0000","address":"Rua XV, 10","notes":"Visita só de manhã"}`
	if rec := env.do(http.MethodPut, "/api/sites/"+id, body, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("ficha: %d %s", rec.Code, rec.Body.String())
	}
	list := decode[SitesResponse](t, env.do(http.MethodGet, "/api/sites", "", withCookie(c)))
	if !list.CanCreate || len(list.Sites) != 2 {
		t.Fatalf("sites = %+v", list)
	}
	var s, def inventory.Site
	for _, x := range list.Sites {
		switch x.ID {
		case id:
			s = x
		case "net_default":
			def = x
		}
	}
	if s.Contact != "Ana (41) 9999-0000" || s.Address != "Rua XV, 10" || s.Notes != "Visita só de manhã" || s.Role != "admin" {
		t.Fatalf("ficha gravada = %+v", s)
	}
	if def.Color == s.Color || def.Agents != 1 || def.Devices == 0 {
		t.Fatalf("locais seguidos deveriam ter cores diferentes: %+v", list.Sites)
	}

	if rec := env.do(http.MethodPut, "/api/sites/"+id+"/archived", `{"archived":true}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("arquivar: %d", rec.Code)
	}
	me = decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	for _, n := range me.Networks {
		if n.ID == id {
			t.Fatal("local arquivado continua no /api/me")
		}
	}
	list = decode[SitesResponse](t, env.do(http.MethodGet, "/api/sites", "", withCookie(c)))
	if last := list.Sites[len(list.Sites)-1]; last.ID != id || !last.Archived {
		t.Fatalf("arquivado deveria vir no fim da lista: %+v", list.Sites)
	}
	// A ficha e o desarquivar valem com o local arquivado.
	if rec := env.do(http.MethodPut, "/api/sites/"+id+"/archived", `{"archived":false}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("desarquivar: %d", rec.Code)
	}
	// Não deixa ficar sem nenhum local ativo.
	if rec := env.do(http.MethodPut, "/api/sites/"+id+"/archived", `{"archived":true}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("arquivar de novo: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/sites/net_default/archived", `{"archived":true}`, withCookie(c)); rec.Code != http.StatusConflict {
		t.Fatalf("arquivar o último local ativo: %d, quer 409", rec.Code)
	}

	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action IN
		('network.created','network.update','network.archived','network.unarchived')`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("auditoria = %d %v, quer 5", n, err)
	}
	var detail string
	if err := env.db.QueryRowContext(ctx, `SELECT detail_json FROM audit_log WHERE action = 'network.update'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if want := `{"address":true,"contact":true,"notes":true}`; detail != want {
		t.Fatalf("auditoria da ficha não pode guardar contato/notas: %s", detail)
	}
}

// Só owner cria; técnico vê o local mas não edita; sem papel = 404; o
// apelido do roteador vale só para roteador do próprio local.
func TestSitesGuards(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	c := env.login("admin", adminPass)
	if rec := env.do(http.MethodPost, "/api/sites", `{"name":"   "}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("nome vazio: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/sites/net_default", `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("ficha mínima: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/sites/net_inexistente", `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("local sem papel: %d, quer 404", rec.Code)
	}

	routers := decode[struct{ Routers []inventory.SiteRouter }](t, env.do(http.MethodGet, "/api/sites/net_default/routers", "", withCookie(c)))
	if len(routers.Routers) == 0 || routers.Routers[0].Devices == 0 {
		t.Fatalf("roteadores = %+v", routers)
	}
	rid := routers.Routers[0].ID
	if rec := env.do(http.MethodPut, "/api/sites/net_default/routers/"+rid+"/nickname", `{"nickname":"Loja Centro"}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("apelido: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/sites/net_default/routers/rtr_outro/nickname", `{"nickname":"x"}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("roteador de outro local: %d, quer 404", rec.Code)
	}
	routers = decode[struct{ Routers []inventory.SiteRouter }](t, env.do(http.MethodGet, "/api/sites/net_default/routers", "", withCookie(c)))
	if routers.Routers[0].Nickname != "Loja Centro" {
		t.Fatalf("apelido não gravou: %+v", routers.Routers[0])
	}

	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician'`); err != nil {
		t.Fatal(err)
	}
	c = env.login("admin", adminPass)
	if rec := env.do(http.MethodPost, "/api/sites", `{"name":"Nova"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("não owner criando: %d, quer 403", rec.Code)
	}
	if rec := env.do(http.MethodPut, "/api/sites/net_default", `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico editando: %d, quer 403", rec.Code)
	}
	list := decode[SitesResponse](t, env.do(http.MethodGet, "/api/sites", "", withCookie(c)))
	if list.CanCreate || len(list.Sites) != 1 || list.Sites[0].Role != "technician" {
		t.Fatalf("técnico vê = %+v", list)
	}
}

// Roteador: confirmar, mover (admin nos dois locais) e a lista de agentes do
// destino com o agente que enxerga o roteador movido.
func TestSitesRouterMove(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	c := env.login("admin", adminPass)
	routers := decode[struct{ Routers []inventory.SiteRouter }](t, env.do(http.MethodGet, "/api/sites/net_default/routers", "", withCookie(c)))
	rid := routers.Routers[0].ID
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/confirm", `{}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("confirmar: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/replace", `{"old_router_id":"`+rid+`"}`, withCookie(c)); rec.Code != http.StatusConflict {
		t.Fatalf("substituir por ele mesmo: %d, quer 409", rec.Code)
	}
	dest := decode[map[string]string](t, env.do(http.MethodPost, "/api/sites", `{"name":"Loja"}`, withCookie(c)))["id"]
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/move", `{"network_id":"net_default"}`, withCookie(c)); rec.Code != http.StatusConflict {
		t.Fatalf("mover para o mesmo local: %d, quer 409", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/move", `{"network_id":"net_sem_papel"}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("destino sem papel: %d, quer 404", rec.Code)
	}
	// Só técnico no destino: não move.
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician' WHERE network_id = ?`, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0`); err != nil {
		t.Fatal(err)
	}
	c = env.login("admin", adminPass)
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/move", `{"network_id":"`+dest+`"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico no destino: %d, quer 403", rec.Code)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(http.MethodPost, "/api/sites/net_default/routers/"+rid+"/move", `{"network_id":"`+dest+`"}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("mover: %d %s", rec.Code, rec.Body.String())
	}
	agents := decode[struct{ Agents []AgentView }](t, env.do(http.MethodGet, "/api/networks/"+dest+"/agents", "", withCookie(c)))
	if len(agents.Agents) != 1 || agents.Agents[0].NetworkID != "net_default" {
		t.Fatalf("agentes do destino = %+v", agents.Agents)
	}
	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'router.moved'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("auditoria router.moved = %d (%v), quer 2 (origem e destino)", n, err)
	}
	// Destino com um roteador de mesma identificação: recusa com código próprio.
	if _, err := env.db.ExecContext(ctx, `INSERT INTO routers (id, network_id, router_key, created_at)
		SELECT 'rtr_igual', 'net_default', router_key, created_at FROM routers WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	rec := env.do(http.MethodPost, "/api/sites/"+dest+"/routers/"+rid+"/move", `{"network_id":"net_default"}`, withCookie(c))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "router_exists") {
		t.Fatalf("destino com a mesma identificação: %d %s", rec.Code, rec.Body)
	}
}

// Exportar e importar rede: admin do local exporta, só o owner importa, a
// segunda importação avisa e as duas pontas ficam na auditoria.
func TestSiteExportImport(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	c := env.login("admin", adminPass)

	if rec := env.do(http.MethodPost, "/api/sites/net_default/export", `{}`, withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("exportar de outra origem: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/net_nada/export", `{}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("exportar local inexistente: %d", rec.Code)
	}
	rec := env.do(http.MethodPost, "/api/sites/net_default/export", `{}`, withCookie(c))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/octet-stream" || rec.Body.Len() == 0 {
		t.Fatalf("exportar: %d %v", rec.Code, rec.Header())
	}
	file := rec.Body.String()
	octet := withHeader("Content-Type", "application/octet-stream")
	for _, ct := range []string{"text/plain", "multipart/form-data; boundary=x"} {
		if rec := env.do(http.MethodPost, "/api/sites/import?duplicate=1", file, withCookie(c), withHeader("Content-Type", ct)); rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("importar como %s: %d, quer 415", ct, rec.Code)
		}
	}
	if rec := env.do(http.MethodPost, "/api/sites/import?duplicate=1", file, withCookie(c), octet, withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("importar de outra origem: %d", rec.Code)
	}

	rec = env.do(http.MethodPost, "/api/sites/import", file, withCookie(c), octet)
	if got := decode[map[string]string](t, rec); rec.Code != http.StatusConflict || got["error"] != "already_imported" || got["id"] != "net_default" {
		t.Fatalf("importar a própria rede: %d %v", rec.Code, got)
	}
	rec = env.do(http.MethodPost, "/api/sites/import?duplicate=1&name=Loja+Centro", file, withCookie(c), octet)
	res := decode[inventory.ImportResult](t, rec)
	if rec.Code != http.StatusCreated || res.Name != "Loja Centro" || res.Devices == 0 {
		t.Fatalf("importar: %d %+v", rec.Code, res)
	}
	for _, path := range []string{"devices", "summary", "session-log", "router", "risks", "indicators", "isolation", "guide", "approvals", "dhcp", "events", "agents"} {
		if rec := env.do(http.MethodGet, "/api/networks/"+res.ID+"/"+path, "", withCookie(c)); rec.Code != http.StatusOK {
			t.Errorf("%s da rede importada: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if rec := env.do(http.MethodPost, "/api/sites/import", "não é um arquivo", withCookie(c), octet); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("arquivo ruim: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/import?name="+strings.Repeat("a", 65), file, withCookie(c), octet); rec.Code != http.StatusBadRequest {
		t.Fatalf("nome longo: %d", rec.Code)
	}
	var n int
	if err := env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'network.exported' AND network_id = 'net_default'
		OR action = 'network.imported' AND network_id = ?`, res.ID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("auditoria = %d (%v), quer 2", n, err)
	}

	// Sem ser owner nem admin do local: não importa nem exporta.
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician'`); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(http.MethodPost, "/api/sites/import", file, withCookie(c), octet); rec.Code != http.StatusForbidden {
		t.Fatalf("importar sem ser owner: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/net_default/export", `{}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("exportar como técnico: %d", rec.Code)
	}
}

// Excluir rede: só o owner, com o nome digitado; a rede some das listas e a
// auditoria continua dizendo o nome dela.
func TestSiteDelete(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	id := decode[map[string]string](t, env.do(http.MethodPost, "/api/sites", `{"name":"Loja"}`, withCookie(c)))["id"]
	del := func(net, body string, code int, want string, opts ...reqOpt) {
		t.Helper()
		rec := env.do(http.MethodPost, "/api/sites/"+net+"/delete", body, append(opts, withCookie(c))...)
		if rec.Code != code || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("excluir %s %s: %d %s, quer %d %s", net, body, rec.Code, rec.Body, code, want)
		}
	}
	del("net_default", `{"name":"Rede padrão"}`, http.StatusConflict, "main_site")
	del("net_nada", `{"name":"x"}`, http.StatusNotFound, "not_found")
	del(id, `{}`, http.StatusBadRequest, "name_mismatch")
	del(id, `x`, http.StatusBadRequest, "bad_json")
	del(id, `{"name":"Loja"}`, http.StatusForbidden, "", withHeader("Origin", "https://evil.example"))
	if _, err := env.db.ExecContext(t.Context(), `UPDATE users SET is_owner = 0`); err != nil {
		t.Fatal(err)
	}
	c = env.login("admin", adminPass)
	del(id, `{"name":"Loja"}`, http.StatusForbidden, "forbidden") // admin do local, mas não owner
	if _, err := env.db.ExecContext(t.Context(), `UPDATE users SET is_owner = 1`); err != nil {
		t.Fatal(err)
	}
	c = env.login("admin", adminPass)
	del(id, `{"name":"Loja"}`, http.StatusOK, `"name":"Loja"`)
	del(id, `{"name":"Loja"}`, http.StatusNotFound, "not_found")
	if list := decode[SitesResponse](t, env.do(http.MethodGet, "/api/sites", "", withCookie(c))); len(list.Sites) != 1 {
		t.Fatalf("sites = %+v", list.Sites)
	}
	rec := env.do(http.MethodGet, "/api/audit?network="+id, "", withCookie(c))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "network.deleted") || !strings.Contains(rec.Body.String(), `"network_name":"Loja"`) {
		t.Fatalf("auditoria: %d %s", rec.Code, rec.Body)
	}
}

// Remover uma faixa: só o owner, recusa a que um agente está vendo e fica na
// auditoria da rede. A prévia do arquivo e a escolha das faixas também são dele.
func TestSiteRouterDeleteAndPreview(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	exec := func(q string) {
		t.Helper()
		if _, err := env.db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO routers (id, network_id, router_key, subnet_cidr, created_at, last_scan_at) VALUES
		('rtr_0123456789abcdef01234567', 'net_default', 'aa:bb:cc:00:00:09', '192.168.15.0/24', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z')`)
	const rid = "rtr_0123456789abcdef01234567"
	octet := withHeader("Content-Type", "application/octet-stream")
	file := env.do(http.MethodPost, "/api/sites/net_default/export", `{}`, withCookie(c)).Body.String()
	rec := env.do(http.MethodPost, "/api/sites/import/preview", file, withCookie(c), octet)
	if pv := decode[inventory.ExportPreview](t, rec); rec.Code != http.StatusOK || len(pv.Routers) != 2 {
		t.Fatalf("prévia: %d %+v", rec.Code, pv)
	}
	if rec := env.do(http.MethodPost, "/api/sites/import/preview", "x", withCookie(c), octet); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("prévia de arquivo ruim: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/sites/import?duplicate=1&router=rtr_nada", file, withCookie(c), octet); rec.Code != http.StatusBadRequest {
		t.Fatalf("faixa inexistente: %d", rec.Code)
	}
	rec = env.do(http.MethodPost, "/api/sites/import?duplicate=1&router="+rid, file, withCookie(c), octet)
	if res := decode[inventory.ImportResult](t, rec); rec.Code != http.StatusCreated || res.Routers != 1 || res.Devices != 0 {
		t.Fatalf("só uma faixa: %d %+v", rec.Code, res)
	}

	del := func(net, router string, code int, want string, opts ...reqOpt) {
		t.Helper()
		rec := env.do(http.MethodPost, "/api/sites/"+net+"/routers/"+router+"/delete", `{}`, append(opts, withCookie(c))...)
		if rec.Code != code || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("remover %s: %d %s, quer %d %s", router, rec.Code, rec.Body, code, want)
		}
	}
	del("net_default", rid, http.StatusForbidden, "", withHeader("Origin", "https://evil.example"))
	del("net_nada", rid, http.StatusNotFound, "not_found")
	del("net_default", "rtr_nada", http.StatusNotFound, "not_found")
	exec(`UPDATE users SET is_owner = 0`)
	c = env.login("admin", adminPass)
	del("net_default", rid, http.StatusForbidden, "forbidden") // admin da rede, mas não owner
	if rec := env.do(http.MethodPost, "/api/sites/import/preview", file, withCookie(c), octet); rec.Code != http.StatusForbidden {
		t.Fatalf("prévia sem ser owner: %d", rec.Code)
	}
	exec(`UPDATE users SET is_owner = 1`)
	c = env.login("admin", adminPass)
	exec(`INSERT INTO agent_scopes (agent_id, router_id, interface, subnet_cidr, last_scan_at) SELECT id, '` + rid + `', 'eth9', '192.168.15.0/24', '2999-01-01T00:00:00.000Z' FROM agents LIMIT 1`)
	del("net_default", rid, http.StatusConflict, "router_in_use")
	exec(`UPDATE agent_scopes SET last_scan_at = '2000-01-01T00:00:00.000Z' WHERE interface = 'eth9'`)
	del("net_default", rid, http.StatusOK, `"name":"192.168.15.0/24"`)
	rec = env.do(http.MethodGet, "/api/audit?network=net_default", "", withCookie(c))
	if !strings.Contains(rec.Body.String(), "router.deleted") {
		t.Fatalf("auditoria: %s", rec.Body)
	}
}
