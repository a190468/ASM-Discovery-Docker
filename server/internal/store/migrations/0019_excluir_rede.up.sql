-- Excluir rede (Gerenciar locais). O histórico dos aparelhos e os eventos da
-- rede continuam só de acréscimo; a exceção é a rede que o dono do servidor
-- mandou excluir, registrada aqui antes da primeira linha apagada.
CREATE TABLE deleted_networks (
  network_id TEXT PRIMARY KEY,
  name       TEXT NOT NULL,   -- para a Auditoria dizer de que rede era a linha
  deleted_at TEXT NOT NULL
);

-- Agentes removidos de uma rede excluída: o certificado deles continua
-- recusado mesmo sem a linha em agents.
CREATE TABLE revoked_agents (
  agent_id   TEXT PRIMARY KEY,
  revoked_at TEXT NOT NULL
);

DROP TRIGGER device_history_no_delete;
CREATE TRIGGER device_history_no_delete BEFORE DELETE ON device_history
WHEN NOT EXISTS (
  SELECT 1 FROM devices d
  JOIN routers r ON r.id = d.router_id
  JOIN deleted_networks x ON x.network_id = r.network_id
  WHERE d.id = OLD.device_id OR d.id = (SELECT merged_into FROM devices WHERE id = OLD.device_id))
BEGIN SELECT RAISE(ABORT, 'device_history é append-only'); END;

DROP TRIGGER network_events_no_delete;
CREATE TRIGGER network_events_no_delete BEFORE DELETE ON network_events
WHEN NOT EXISTS (SELECT 1 FROM deleted_networks WHERE network_id = OLD.network_id)
BEGIN SELECT RAISE(ABORT, 'network_events é append-only'); END;
