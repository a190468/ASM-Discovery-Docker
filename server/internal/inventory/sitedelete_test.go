package inventory_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// content é tudo o que a rede tem no banco, sem o cabeçalho com a hora.
func content(t *testing.T, e *inventory.Engine, id string) string {
	t.Helper()
	_, rows, _ := strings.Cut(plain(t, export(t, e, id)), "\n")
	return rows
}

func column(t *testing.T, db *store.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// leftovers procura os ids em todas as colunas de todas as tabelas. Uma tabela
// nova que a exclusão esqueceu aparece aqui.
func leftovers(t *testing.T, db *store.DB, ids []string) []string {
	t.Helper()
	keep := map[string]bool{"audit_log": true, "deleted_networks": true, "revoked_agents": true, "api_usage": true}
	var out []string
	for _, tc := range column(t, db, `SELECT m.name || '.' || c.name FROM sqlite_master m, pragma_table_info(m.name) c
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'`) {
		table, col, _ := strings.Cut(tc, ".")
		if keep[table] {
			continue
		}
		for _, v := range column(t, db, `SELECT DISTINCT CAST(`+col+` AS TEXT) FROM `+table+` WHERE `+col+` IS NOT NULL`) {
			for _, id := range ids {
				if strings.Contains(v, id) {
					out = append(out, tc+" = "+v)
				}
			}
		}
	}
	return out
}

func siteIDs(t *testing.T, db *store.DB, net string) []string {
	t.Helper()
	return column(t, db, `SELECT ?1 UNION SELECT id FROM routers WHERE network_id = ?1 UNION SELECT id FROM agents WHERE network_id = ?1
		UNION SELECT d.id FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?1`, net)
}

func owner(t *testing.T, db *store.DB) {
	t.Helper()
	must(t, db, `INSERT INTO users (id, username, password_hash, is_owner, created_at) VALUES ('usr_dono', 'dono', 'x', 1, '2026-12-01T00:00:00.000Z')`)
	must(t, db, `INSERT INTO role_bindings (user_id, network_id, role, granted_at) VALUES ('usr_dono', 'net_default', 'admin', '2026-12-01T00:00:00.000Z')`)
}

// Excluir a rede importada não deixa nenhum id dela no banco e não muda uma
// linha da rede que tem os mesmos IPs, MACs e roteador.
func TestDeleteSiteLeavesNothing(t *testing.T) {
	ctx := t.Context()
	e, db, _ := source(t)
	owner(t, db)
	res, err := e.ImportNetwork(ctx, bytes.NewReader(export(t, e, inventory.DefaultNetwork)), "Cópia", true)
	if err != nil {
		t.Fatal(err)
	}
	now := "2026-12-28T12:00:00.000Z"
	dev := column(t, db, `SELECT d.id FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = ? LIMIT 1`, res.ID)[0]
	agent := column(t, db, `SELECT id FROM agents WHERE network_id = ?`, res.ID)[0]
	must(t, db, `INSERT INTO user_prefs (user_id, key, value, updated_at) VALUES ('usr_dono', 'events.read_until.' || ?1, ?2, ?2), ('usr_dono', 'ui.network', ?1, ?2)`, res.ID, now)
	must(t, db, `INSERT INTO api_usage (at, kind, network_id, asset_id, device_name, input_tokens, cost_usd) VALUES (?, 'analise', ?, ?, 'TV da Tata', 10, 0.5)`, now, res.ID, dev)
	must(t, db, `INSERT INTO pairing_tokens (id, token_hash, network_id, created_at, expires_at) VALUES ('ptk_1', 'h', ?, ?, ?)`, res.ID, now, now)
	must(t, db, `INSERT INTO results (result_id, agent_id, kind, observed_at, received_at) VALUES ('res_x', ?, 'scan', ?, ?)`, agent, now, now)
	must(t, db, `INSERT INTO audit_log (created_at, network_id, action) VALUES (?, ?, 'network.imported')`, now, res.ID)
	if err := e.SetAutoScan(ctx, res.ID, false); err != nil {
		t.Fatal(err)
	}

	ids, keep := siteIDs(t, db, res.ID), content(t, e, inventory.DefaultNetwork)
	if len(leftovers(t, db, ids)) == 0 {
		t.Fatal("a busca por sobras não achou nem a rede inteira")
	}
	out, err := e.DeleteSite(ctx, "usr_dono", res.ID, " Cópia ")
	if err != nil {
		t.Fatal(err)
	}
	if out.Name != "Cópia" || out.Routers != res.Routers || out.Devices != res.Devices || out.Events != int64(res.Events) {
		t.Fatalf("resultado = %+v, importados = %+v", out, res)
	}
	if left := leftovers(t, db, ids); len(left) > 0 {
		t.Fatalf("sobrou no banco:\n%s", strings.Join(left, "\n"))
	}
	if n := count(t, db, `SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("referências quebradas = %d", n)
	}
	if content(t, e, inventory.DefaultNetwork) != keep {
		t.Fatal("a outra rede mudou")
	}
	if n := count(t, db, `SELECT COUNT(*) FROM api_usage WHERE cost_usd = 0.5 AND device_name = '' AND asset_id IS NULL`); n != 1 {
		t.Fatal("o gasto da API deveria ficar, sem o aparelho")
	}
	if n := count(t, db, `SELECT COUNT(*) FROM audit_log WHERE network_id = ?`, res.ID); n != 1 {
		t.Fatal("a auditoria da rede excluída deveria ficar")
	}
	if revoked, err := e.AgentRevoked(ctx, agent); err != nil || !revoked {
		t.Fatalf("agente removido da rede excluída voltaria a entrar: %v %v", revoked, err)
	}
	// O histórico das outras redes continua protegido.
	for _, q := range []string{`DELETE FROM device_history`, `DELETE FROM network_events`} {
		if _, err := db.ExecContext(ctx, q); err == nil {
			t.Fatalf("%s deveria ser recusado", q)
		}
	}
}

// O caso da Rede Tata: a rede importada tem o roteador da viagem e o da casa,
// que também existe na rede principal. Mover o de casa para um local novo e
// excluir esse local tira só a cópia; exportar antes permite voltar atrás.
func TestDeleteSiteAfterMoveCleansOneRouter(t *testing.T) {
	ctx := t.Context()
	src, srcDB := install(t)
	owner(t, srcDB)
	at := time.Now().UTC().Add(-time.Hour)
	scan := func(e *inventory.Engine, agent, subnet, gw string, macs ...string) {
		t.Helper()
		at = at.Add(time.Minute)
		sc := proto.ScanScope{Interface: "eth0", Subnet: subnet + "0/24", AgentIP: subnet + "2", GatewayIP: subnet + "1", GatewayMAC: gw, Swept: true}
		for i, m := range macs {
			sc.Devices = append(sc.Devices, proto.ScanDevice{IP: subnet + string(rune('5'+i)), MAC: m})
		}
		raw := mustJSON(t, proto.ScanResult{ScanID: "s", StartedAt: at.UnixMilli(), FinishedAt: at.UnixMilli(), CIDRs: []string{sc.Subnet}, Scopes: []proto.ScanScope{sc}})
		if _, err := e.Ingest(ctx, agent, &proto.Result{ResultID: proto.NewID("res"), Kind: proto.KindScan, ObservedAt: at.UnixMilli(), Data: raw}); err != nil {
			t.Fatal(err)
		}
	}
	const homeGW, tripGW = "aa:aa:aa:00:00:01", "78:e9:cf:75:1a:20"
	home := []string{"10:00:00:00:00:01", "10:00:00:00:00:02", "10:00:00:00:00:03"}
	trip := []string{"20:00:00:00:00:01", "20:00:00:00:00:02"}
	vm := proto.NewID("agt")
	scan(src, vm, "192.168.15.", tripGW, trip...)
	scan(src, vm, "192.168.68.", homeGW, home...)

	e, db := install(t)
	owner(t, db)
	agent := proto.NewID("agt")
	scan(e, agent, "192.168.68.", homeGW, home...)
	tata, err := e.ImportNetwork(ctx, bytes.NewReader(export(t, src, inventory.DefaultNetwork)), "Rede Tata", false)
	if err != nil {
		t.Fatal(err)
	}
	keep := content(t, e, inventory.DefaultNetwork)
	list, err := e.SiteRouters(ctx, tata.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("roteadores da Rede Tata = %+v (%v)", list, err)
	}
	var homeRouter string
	for _, r := range list {
		if r.Subnet == "192.168.68.0/24" {
			homeRouter = r.ID
		}
	}
	temp, err := e.CreateSite(ctx, "Apagar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.MoveRouter(ctx, tata.ID, homeRouter, temp); err != nil {
		t.Fatal(err)
	}
	backup := export(t, e, temp)
	out, err := e.DeleteSite(ctx, "usr_dono", temp, "Apagar")
	if err != nil || out.Routers != 1 || out.Devices != len(home) {
		t.Fatalf("excluir: %+v %v", out, err)
	}
	ips := column(t, db, `SELECT d.current_ip FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?`, tata.ID)
	if len(ips) != len(trip) {
		t.Fatalf("Rede Tata ficou com %v", ips)
	}
	for _, ip := range ips {
		if !strings.HasPrefix(ip, "192.168.15.") {
			t.Fatalf("%s ainda está na Rede Tata", ip)
		}
	}
	if content(t, e, inventory.DefaultNetwork) != keep {
		t.Fatal("a rede principal mudou")
	}
	// O agente continua ligado e varrendo a casa: nada volta para a Rede Tata.
	scan(e, agent, "192.168.68.", homeGW, home...)
	if n := count(t, db, `SELECT COUNT(*) FROM routers WHERE network_id = ?`, tata.ID); n != 1 {
		t.Fatalf("roteadores da Rede Tata depois de varrer = %d", n)
	}
	back, err := e.ImportNetwork(ctx, bytes.NewReader(backup), "", false)
	if err != nil || back.Devices != len(home) {
		t.Fatalf("voltar atrás pelo arquivo: %+v %v", back, err)
	}
}

func TestDeleteSiteGuards(t *testing.T) {
	ctx := t.Context()
	e, db := install(t)
	owner(t, db)
	id, err := e.CreateSite(ctx, "Loja")
	if err != nil {
		t.Fatal(err)
	}
	try := func(what, net, name string, want error) {
		t.Helper()
		if _, err := e.DeleteSite(ctx, "usr_dono", net, name); !errors.Is(err, want) {
			t.Fatalf("%s: %v, quer %v", what, err, want)
		}
	}
	try("rede principal", inventory.DefaultNetwork, "Rede padrão", inventory.ErrMainSite)
	try("inexistente", "net_nada", "x", inventory.ErrNotFound)
	try("nome errado", id, "loja", inventory.ErrNameMismatch)
	try("sem nome", id, "", inventory.ErrNameMismatch)
	agent := proto.NewID("agt")
	if err := e.AgentEnrolledIn(ctx, agent, id, "h", "v", ""); err != nil {
		t.Fatal(err)
	}
	block := func(want string) {
		t.Helper()
		sites, err := e.Sites(ctx, "usr_dono")
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sites {
			if s.ID == id && s.DeleteBlock != want || s.ID == inventory.DefaultNetwork && s.DeleteBlock != "main" {
				t.Fatalf("%s: delete_block = %q", s.Name, s.DeleteBlock)
			}
		}
	}
	block("agents")
	try("com agente", id, "Loja", inventory.ErrSiteHasAgents)
	if err := e.RevokeAgent(ctx, id, agent); err != nil {
		t.Fatal(err)
	}
	block("")
	if err := e.ArchiveSite(ctx, "usr_dono", inventory.DefaultNetwork, true); err != nil {
		t.Fatal(err)
	}
	try("última ativa", id, "Loja", inventory.ErrLastSite)
	if err := e.ArchiveSite(ctx, "usr_dono", inventory.DefaultNetwork, false); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM deleted_networks`); n != 0 {
		t.Fatal("recusa não pode deixar a rede marcada como excluída")
	}
	// Arquivada também pode ser excluída.
	if err := e.ArchiveSite(ctx, "usr_dono", id, true); err != nil {
		t.Fatal(err)
	}
	try("arquivada", id, "Loja", nil)
	if revoked, _ := e.AgentRevoked(ctx, agent); !revoked {
		t.Fatal("o certificado do agente removido voltou a valer")
	}
}

// Registro juntado cujo aparelho está hoje em outra rede: o histórico fica
// com quem o mostra, nos dois sentidos.
func TestDeleteSiteMergedAcrossNetworks(t *testing.T) {
	ctx := t.Context()
	e, db := install(t)
	owner(t, db)
	const now = "2026-12-28T12:00:00.000Z"
	x, _ := e.CreateSite(ctx, "X")
	must(t, db, `INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('rtr_x', ?, 'x', ?), ('rtr_n', 'net_default', 'n', ?)`, x, now, now)
	must(t, db, `INSERT INTO devices (id, router_id, presence_state, first_seen_at, last_seen_at, merged_into) VALUES
		('dev_n', 'rtr_n', 'online', ?1, ?1, NULL), ('dev_x', 'rtr_x', 'online', ?1, ?1, NULL),
		('dev_sombra_de_n', 'rtr_x', 'absent', ?1, ?1, 'dev_n'), ('dev_sombra_de_x', 'rtr_n', 'absent', ?1, ?1, 'dev_x')`, now)
	must(t, db, `INSERT INTO device_history (device_id, created_at, observed_at, origin, kind) SELECT id, ?1, ?1, 'scan', 'new' FROM devices`, now)
	if _, err := e.DeleteSite(ctx, "usr_dono", x, "X"); err != nil {
		t.Fatal(err)
	}
	if got := column(t, db, `SELECT d.id FROM devices d JOIN device_history h ON h.device_id = d.id WHERE d.router_id = 'rtr_n' ORDER BY d.id`); strings.Join(got, " ") != "dev_n dev_sombra_de_n" {
		t.Fatalf("ficaram %v", got)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM device_history`); n != 2 {
		t.Fatalf("histórico = %d linhas, quer 2", n)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
