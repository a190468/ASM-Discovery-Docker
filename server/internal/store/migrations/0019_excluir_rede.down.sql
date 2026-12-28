DROP TRIGGER network_events_no_delete;
CREATE TRIGGER network_events_no_delete BEFORE DELETE ON network_events
BEGIN SELECT RAISE(ABORT, 'network_events é append-only'); END;

DROP TRIGGER device_history_no_delete;
CREATE TRIGGER device_history_no_delete BEFORE DELETE ON device_history
BEGIN SELECT RAISE(ABORT, 'device_history é append-only'); END;

-- A versão anterior só recusa o certificado de quem está em agents.
INSERT OR IGNORE INTO agents (id, network_id, status, revoked_at)
SELECT agent_id, 'net_default', 'offline', revoked_at FROM revoked_agents;
DROP TABLE revoked_agents;
DROP TABLE deleted_networks;
