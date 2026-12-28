package store

import "testing"

// 0019: só o histórico de rede excluída pode ser apagado; ao descer, o agente
// removido de uma rede excluída continua recusado.
func TestMigration0019DeletedNetwork(t *testing.T) {
	db := open(t)
	if _, err := db.MigrateTo(ctx, 19); err != nil {
		t.Fatal(err)
	}
	const now = "2026-12-28T10:00:00.000Z"
	exec := func(q string) error {
		_, err := db.ExecContext(ctx, q)
		return err
	}
	for _, q := range []string{
		`INSERT INTO networks (id, name, created_at) VALUES ('net_a', 'A', '` + now + `'), ('net_b', 'B', '` + now + `')`,
		`INSERT INTO routers (id, network_id, router_key, created_at) VALUES ('rtr_a', 'net_a', 'k', '` + now + `'), ('rtr_b', 'net_b', 'k', '` + now + `')`,
		`INSERT INTO devices (id, router_id, presence_state, first_seen_at, last_seen_at) VALUES
			('dev_a', 'rtr_a', 'online', '` + now + `', '` + now + `'), ('dev_b', 'rtr_b', 'online', '` + now + `', '` + now + `')`,
		`INSERT INTO device_history (device_id, created_at, observed_at, origin, kind) VALUES
			('dev_a', '` + now + `', '` + now + `', 'scan', 'new'), ('dev_b', '` + now + `', '` + now + `', 'scan', 'new')`,
		`INSERT INTO network_events (network_id, created_at, observed_at, kind) VALUES
			('net_a', '` + now + `', '` + now + `', 'x'), ('net_b', '` + now + `', '` + now + `', 'x')`,
		`INSERT INTO deleted_networks (network_id, name, deleted_at) VALUES ('net_a', 'A', '` + now + `')`,
		`INSERT INTO revoked_agents (agent_id, revoked_at) VALUES ('agt_a', '` + now + `')`,
		`DELETE FROM device_history WHERE device_id = 'dev_a'`,
		`DELETE FROM network_events WHERE network_id = 'net_a'`,
	} {
		if err := exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	refused := func(when string) {
		t.Helper()
		for _, q := range []string{`DELETE FROM device_history`, `DELETE FROM network_events`} {
			if err := exec(q); err == nil {
				t.Fatalf("%s: %s deveria ser recusado", when, q)
			}
		}
	}
	refused("v19")
	if _, err := db.MigrateTo(ctx, 18); err != nil {
		t.Fatal(err)
	}
	refused("v18")
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE id = 'agt_a' AND revoked_at IS NOT NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("agente removido depois de descer = %d (%v)", n, err)
	}
	if _, err := db.MigrateTo(ctx, 19); err != nil {
		t.Fatalf("subir de novo: %v", err)
	}
}
