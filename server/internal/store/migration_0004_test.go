package store

import "testing"

// 0004: roteadores vistos só por pontes de container vão para uma rede
// arquivada, e o "Varrer agora" deixa de mandar essas sub-redes.
func TestMigration0004MovesContainerBridges(t *testing.T) {
	db := open(t)
	if _, err := db.MigrateTo(ctx, 3); err != nil {
		t.Fatal(err)
	}
	now := "2026-12-18T10:00:00.000Z"
	for _, q := range []string{
		`INSERT INTO agents (id, network_id) VALUES ('agt_1', 'net_default')`,
		`INSERT INTO routers (id, network_id, router_key, created_at) VALUES
			('rtr_lan', 'net_default', 'aa:bb:cc:dd:ee:ff', '` + now + `'),
			('rtr_d0', 'net_default', 'subnet:172.17.0.0/24', '` + now + `'),
			('rtr_br', 'net_default', 'subnet:172.18.0.0/24', '` + now + `')`,
		`INSERT INTO agent_scopes (agent_id, router_id, interface, subnet_cidr) VALUES
			('agt_1', 'rtr_lan', 'ens33', '192.168.68.0/24'),
			('agt_1', 'rtr_d0', 'docker0', '172.17.0.0/24'),
			('agt_1', 'rtr_br', 'br-3f2a9c1d7e10', '172.18.0.0/24')`,
		`INSERT INTO devices (id, router_id, current_ip, presence_state, first_seen_at, last_seen_at) VALUES
			('dev_lan', 'rtr_lan', '192.168.68.126', 'online', '` + now + `', '` + now + `'),
			('dev_d0', 'rtr_d0', '172.17.0.1', 'online', '` + now + `', '` + now + `'),
			('dev_br', 'rtr_br', '172.18.0.2', 'online', '` + now + `', '` + now + `')`,
		`INSERT INTO device_approvals (device_id, network_id, status, decided_at) VALUES ('dev_br', 'net_default', 'pending', '` + now + `')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.MigrateTo(ctx, 4); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT COUNT(*) FROM routers WHERE network_id = 'net_containers'`); n != 2 {
		t.Fatalf("roteadores movidos = %d, quero 2", n)
	}
	if n := count(`SELECT COUNT(*) FROM routers WHERE network_id = 'net_default'`); n != 1 {
		t.Fatalf("roteadores na rede padrão = %d, quero 1", n)
	}
	if n := count(`SELECT COUNT(*) FROM agent_scopes`); n != 1 {
		t.Fatalf("escopos = %d, quero só o da LAN", n)
	}
	if n := count(`SELECT COUNT(*) FROM networks WHERE id = 'net_containers' AND archived = 1`); n != 1 {
		t.Fatal("rede de containers não foi criada arquivada")
	}
	if n := count(`SELECT COUNT(*) FROM device_approvals WHERE network_id = 'net_containers'`); n != 1 {
		t.Fatal("aprovação do aparelho de container não acompanhou o roteador")
	}
	if n := count(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'm0004_routers'`); n != 0 {
		t.Fatal("tabela auxiliar ficou no banco")
	}

	if _, err := db.MigrateTo(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT COUNT(*) FROM routers WHERE network_id = 'net_default'`); n != 3 {
		t.Fatalf("down: roteadores na rede padrão = %d, quero 3", n)
	}
}

// Sem pontes de container, a 0004 não cria a rede arquivada.
func TestMigration0004NoopWithoutContainers(t *testing.T) {
	db := open(t)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM networks WHERE id = 'net_containers'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rede de containers = %d, %v", n, err)
	}
}
