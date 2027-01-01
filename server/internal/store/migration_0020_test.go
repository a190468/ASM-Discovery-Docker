package store

import "testing"

// 0020: o que já era varrido entra como legacy no local do AGENTE (também o
// roteador movido para outro local); rede sem agente ativo não entra.
func TestMigration0020LegacyScans(t *testing.T) {
	db := open(t)
	if _, err := db.MigrateTo(ctx, 19); err != nil {
		t.Fatal(err)
	}
	const now = "'2026-12-28T10:00:00.000Z'"
	for _, q := range []string{
		`INSERT INTO networks (id, name, created_at) VALUES ('net_a', 'A', ` + now + `), ('net_b', 'B', ` + now + `), ('net_c', 'C', ` + now + `)`,
		`INSERT INTO agents (id, network_id, revoked_at) VALUES ('agt_a', 'net_a', NULL), ('agt_c', 'net_c', ` + now + `)`,
		`INSERT INTO routers (id, network_id, router_key, subnet_cidr, gateway_mac, created_at) VALUES
			('rtr_a', 'net_a', 'mac_a', '10.0.0.0/24', 'mac_a', ` + now + `), ('rtr_b', 'net_b', 'mac_b', '10.0.1.0/24', 'mac_b', ` + now + `),
			('rtr_c', 'net_c', 'mac_c', '10.0.2.0/24', 'mac_c', ` + now + `)`,
		`INSERT INTO router_sources (router_id, network_id) VALUES ('rtr_b', 'net_a')`,
		`INSERT INTO agent_scopes (agent_id, router_id, interface, vlan_id, subnet_cidr) VALUES ('agt_a', 'rtr_a', 'eth0', NULL, '10.0.0.0/24'),
			('agt_a', 'rtr_b', 'eth0.20', 20, '10.0.1.0/24'), ('agt_c', 'rtr_c', 'eth0', NULL, '10.0.2.0/24')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := db.MigrateTo(ctx, 20); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db.QueryRowContext(ctx, `SELECT group_concat(x, ' ') FROM (SELECT network_id || '/' || router_key || '/' || status || '/' || COALESCE(vlan_id, 0) AS x
		FROM scan_authorizations ORDER BY router_key)`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "net_a/mac_a/legacy/0 net_a/mac_b/legacy/20"; got != want {
		t.Fatalf("legacy = %q, esperava %q", got, want)
	}
	if _, err := db.MigrateTo(ctx, 19); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MigrateTo(ctx, 20); err != nil {
		t.Fatalf("subir de novo: %v", err)
	}
}
