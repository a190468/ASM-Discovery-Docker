package store

import "testing"

// 0017: a identificação do roteador passa a ser única por local. Roteador
// movido pelo admin continua aceitando os agentes da origem; escopo que ligava
// um agente ao roteador de outro local sem ninguém ter movido sai.
func TestMigration0017RouterKeyPerSite(t *testing.T) {
	db := open(t)
	if _, err := db.MigrateTo(ctx, 16); err != nil {
		t.Fatal(err)
	}
	const now = "2026-12-21T10:00:00.000Z"
	exec := func(q string) error {
		_, err := db.ExecContext(ctx, q)
		return err
	}
	for _, q := range []string{
		`INSERT INTO networks (id, name, created_at) VALUES ('net_a', 'A', '` + now + `'), ('net_b', 'B', '` + now + `')`,
		`INSERT INTO agents (id, network_id) VALUES ('agt_a', 'net_a'), ('agt_b', 'net_b')`,
		`INSERT INTO routers (id, network_id, router_key, nickname, created_at, confirmed_at) VALUES
			('rtr_movido', 'net_b', 'aa:bb:cc:dd:ee:ff', 'Loja', '` + now + `', '` + now + `'),
			('rtr_misturado', 'net_a', 'subnet:192.168.1.0/24', NULL, '` + now + `', NULL)`,
		`INSERT INTO agent_scopes (agent_id, router_id, interface, subnet_cidr) VALUES
			('agt_a', 'rtr_movido', 'eth0', '192.168.0.0/24'),
			('agt_a', 'rtr_misturado', 'eth1', '192.168.1.0/24'),
			('agt_b', 'rtr_misturado', 'eth0', '192.168.1.0/24')`,
		`INSERT INTO devices (id, router_id, presence_state, first_seen_at, last_seen_at) VALUES
			('dev_1', 'rtr_movido', 'online', '` + now + `', '` + now + `')`,
		`INSERT INTO router_checks (router_id, network_id, agent_id, result_id, checked_at, data_json)
			VALUES ('rtr_movido', 'net_b', 'agt_a', 'res_1', '` + now + `', '{}')`,
		`INSERT INTO network_events (network_id, router_id, created_at, observed_at, kind, detail) VALUES
			('net_b', 'rtr_movido', '` + now + `', '` + now + `', 'router_moved_in', 'net_a → rtr_movido')`,
	} {
		if err := exec(q); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := db.MigrateTo(ctx, 17); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, q string
		want    int
	}{
		{"roteadores com os dados", `SELECT COUNT(*) FROM routers WHERE id = 'rtr_misturado' OR (nickname = 'Loja' AND confirmed_at IS NOT NULL)`, 2},
		{"aparelhos", `SELECT COUNT(*) FROM devices`, 1},
		{"verificações", `SELECT COUNT(*) FROM router_checks`, 1},
		{"origem do roteador movido", `SELECT COUNT(*) FROM router_sources WHERE router_id = 'rtr_movido' AND network_id = 'net_a'`, 1},
		{"origens no total", `SELECT COUNT(*) FROM router_sources`, 1},
		{"escopos legítimos", `SELECT COUNT(*) FROM agent_scopes WHERE agent_id = 'agt_a'`, 2},
		{"escopo indevido", `SELECT COUNT(*) FROM agent_scopes WHERE agent_id = 'agt_b'`, 0},
		{"referências quebradas", `SELECT COUNT(*) FROM pragma_foreign_key_check`, 0},
		{"tabela auxiliar", `SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'm0017%'`, 0},
	} {
		if n := count(c.q); n != c.want {
			t.Errorf("%s = %d, quer %d", c.what, n, c.want)
		}
	}
	if err := exec(`INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('rtr_b', 'net_b', 'subnet:192.168.1.0/24', '` + now + `')`); err != nil {
		t.Fatalf("mesma chave em outro local: %v", err)
	}
	if err := exec(`INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('rtr_x', 'net_b', 'subnet:192.168.1.0/24', '` + now + `')`); err == nil {
		t.Fatal("mesma chave no mesmo local deveria ser recusada")
	}
	if err := exec(`INSERT INTO devices (id, router_id, first_seen_at, last_seen_at) VALUES ('dev_x', 'rtr_nada', '` + now + `', '` + now + `')`); err == nil {
		t.Fatal("a chave estrangeira para routers deixou de valer")
	}

	// Desce mesmo com a chave repetida em dois locais, sem perder roteador.
	if _, err := db.MigrateTo(ctx, 16); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT COUNT(*) FROM routers`); n != 3 {
		t.Fatalf("roteadores depois de descer = %d, quer 3", n)
	}
	if n := count(`SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("referências quebradas depois de descer = %d", n)
	}
	if _, err := db.MigrateTo(ctx, 17); err != nil {
		t.Fatalf("subir de novo: %v", err)
	}
}
