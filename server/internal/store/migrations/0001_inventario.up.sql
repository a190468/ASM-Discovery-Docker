-- 0001: inventário, histórico e eventos (Marco 1). ARCHITECTURE.md §5.
-- Regras de paridade com o ASM v0.8.5 (Inventory.xojo_code): histórico append-only,
-- presença por contagem de rodadas, portas com estado miss1 para UDP.
-- Datas são TEXT ISO 8601 UTC com milissegundos ("2026-12-17T17:14:48.000Z").

CREATE TABLE networks (
  id             TEXT PRIMARY KEY,
  name           TEXT NOT NULL,
  contact        TEXT,
  address        TEXT,
  notes          TEXT,
  archived       INTEGER NOT NULL DEFAULT 0,
  retention_days INTEGER,
  created_at     TEXT NOT NULL
);

-- Modo standalone: todo agente e roteador cai na rede padrão até existir a UI
-- de "Roteador novo. De qual rede é?" (ARCHITECTURE.md §3.1).
INSERT INTO networks (id, name, created_at) VALUES ('net_default', 'Rede padrão', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

-- Roteador = gateway visto por um agente. router_key é o MAC do gateway, ou
-- "subnet:<cidr>" quando o escopo não tem gateway com MAC conhecido.
CREATE TABLE routers (
  id                TEXT PRIMARY KEY,
  network_id        TEXT NOT NULL REFERENCES networks(id),
  router_key        TEXT NOT NULL UNIQUE,
  gateway_mac       TEXT,
  gateway_ip        TEXT,
  subnet_cidr       TEXT,
  nickname          TEXT,
  expected_dns      TEXT,
  auto_scan_enabled INTEGER NOT NULL DEFAULT 1,
  scan_interval_sec INTEGER,
  created_at        TEXT NOT NULL,
  -- observed_at da última varredura aplicada (relógio do agente); varreduras
  -- mais antigas que esta chegam fora de ordem e não mudam presença.
  last_scan_at      TEXT
);

CREATE TABLE agents (
  id            TEXT PRIMARY KEY,
  network_id    TEXT NOT NULL REFERENCES networks(id),
  name          TEXT,
  hostname      TEXT,
  status        TEXT NOT NULL DEFAULT 'offline',  -- online | offline
  version       TEXT,
  proto_version INTEGER,
  enrolled_at   TEXT,
  last_seen_at  TEXT,
  offline_since TEXT
);

CREATE TABLE agent_scopes (
  agent_id     TEXT NOT NULL REFERENCES agents(id),
  router_id    TEXT NOT NULL REFERENCES routers(id),
  interface    TEXT NOT NULL,
  subnet_cidr  TEXT NOT NULL,
  vlan_id      INTEGER,
  agent_ip     TEXT,
  agent_mac    TEXT,
  last_scan_at TEXT,
  PRIMARY KEY (agent_id, router_id, interface)
);

-- Aparelho lógico. Campos detected_* vêm só da varredura; o usuário escreve
-- nos campos custom_*/room/owner/..., que a varredura nunca sobrescreve.
CREATE TABLE devices (
  id                TEXT PRIMARY KEY,
  router_id         TEXT NOT NULL REFERENCES routers(id),
  current_ip        TEXT,
  current_mac       TEXT,
  detected_name     TEXT,
  detected_hostname TEXT,
  detected_netbios  TEXT,
  detected_type     TEXT,
  detected_model    TEXT,
  detected_services TEXT,
  detected_sources  TEXT,
  vendor            TEXT,
  custom_name       TEXT,
  custom_type       TEXT,
  room              TEXT,
  owner             TEXT,
  purchase_ym       TEXT,
  notes             TEXT,
  is_favorite       INTEGER NOT NULL DEFAULT 0,
  is_gateway        INTEGER NOT NULL DEFAULT 0,
  -- new | online | absent | unknown. unknown = agente do escopo offline (§4.2).
  presence_state    TEXT NOT NULL,
  missed_scans      INTEGER NOT NULL DEFAULT 0,
  seen_count        INTEGER NOT NULL DEFAULT 0,
  last_latency_ms   REAL,
  auth_status       TEXT,
  first_seen_at     TEXT NOT NULL,
  last_seen_at      TEXT NOT NULL,
  ports_checked_at  TEXT,
  ports_checked_ip  TEXT,
  merged_into       TEXT REFERENCES devices(id)
);
CREATE INDEX idx_devices_router_ip ON devices(router_id, current_ip);

-- MACs do aparelho lógico (vários por aparelho, com histórico).
-- link_reason: first_seen | orphan_ip | mdns_name | hostname | manual_merge.
CREATE TABLE device_macs (
  mac            TEXT NOT NULL,
  device_id      TEXT NOT NULL REFERENCES devices(id),
  is_private_mac INTEGER NOT NULL DEFAULT 0,
  link_reason    TEXT NOT NULL,
  first_seen_at  TEXT NOT NULL,
  last_seen_at   TEXT NOT NULL,
  PRIMARY KEY (mac, device_id)
);
CREATE INDEX idx_device_macs_device ON device_macs(device_id);

-- state: open | closed | miss1 (UDP: 1 sondagem sem resposta, ainda conta como aberta).
CREATE TABLE port_states (
  device_id          TEXT NOT NULL REFERENCES devices(id),
  proto              TEXT NOT NULL,  -- tcp | udp
  port               INTEGER NOT NULL,
  state              TEXT NOT NULL,
  consecutive_misses INTEGER NOT NULL DEFAULT 0,
  banner             TEXT,
  first_open_at      TEXT,
  last_open_at       TEXT,
  last_checked_at    TEXT NOT NULL,
  PRIMARY KEY (device_id, proto, port)
);

-- Histórico append-only por aparelho (asset_events do original). Os textos
-- são montados na exibição, no idioma ativo; aqui só fatos estruturados.
-- origin: scan | probe | user | system | analysis
-- kind:   new | returned | absent | changed | mac_changed | port_opened | port_closed
CREATE TABLE device_history (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id   TEXT NOT NULL REFERENCES devices(id),
  created_at  TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  origin      TEXT NOT NULL,
  kind        TEXT NOT NULL,
  field       TEXT,
  old_value   TEXT,
  new_value   TEXT,
  ref         TEXT
);
CREATE INDEX idx_history_device ON device_history(device_id, observed_at);
CREATE INDEX idx_history_observed ON device_history(observed_at);
CREATE TRIGGER device_history_no_update BEFORE UPDATE ON device_history
BEGIN SELECT RAISE(ABORT, 'device_history é append-only'); END;
CREATE TRIGGER device_history_no_delete BEFORE DELETE ON device_history
BEGIN SELECT RAISE(ABORT, 'device_history é append-only'); END;

-- Eventos do agente e da rede (não pertencem a um aparelho): agent_offline,
-- agent_online, router_new. Um único agent_offline substitui a enxurrada de
-- ausências (§4.2). Append-only como o histórico.
CREATE TABLE network_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id  TEXT NOT NULL REFERENCES networks(id),
  agent_id    TEXT,
  router_id   TEXT,
  created_at  TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  kind        TEXT NOT NULL,
  detail      TEXT
);
CREATE INDEX idx_network_events ON network_events(network_id, observed_at);
CREATE TRIGGER network_events_no_update BEFORE UPDATE ON network_events
BEGIN SELECT RAISE(ABORT, 'network_events é append-only'); END;
CREATE TRIGGER network_events_no_delete BEFORE DELETE ON network_events
BEGIN SELECT RAISE(ABORT, 'network_events é append-only'); END;

-- Auditoria (§3.1). Não editável pela aplicação; a purga (2 anos) virá por job.
CREATE TABLE audit_log (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL,
  actor_user_id  TEXT,
  actor_agent_id TEXT,
  network_id     TEXT,
  action         TEXT NOT NULL,
  target_type    TEXT,
  target_id      TEXT,
  source_ip      TEXT,
  detail_json    TEXT
);
CREATE INDEX idx_audit_created ON audit_log(created_at);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log é append-only'); END;

-- Resultados recebidos dos agentes: deduplicação por result_id (ACK só depois
-- do commit) e evidência bruta. data é apagado depois de 30 dias (§6.6); a
-- linha some junto, bem depois do limite de 7 dias do buffer do agente.
CREATE TABLE results (
  result_id   TEXT PRIMARY KEY,
  agent_id    TEXT NOT NULL,
  kind        TEXT NOT NULL,
  cmd_id      TEXT,
  observed_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  data        TEXT
);
CREATE INDEX idx_results_received ON results(received_at);

-- Cada rodada de descoberta por roteador. applied = 0: chegou fora de ordem
-- (observed_at anterior à última aplicada) e não mudou presença.
CREATE TABLE scans (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  router_id    TEXT NOT NULL REFERENCES routers(id),
  agent_id     TEXT NOT NULL,
  result_id    TEXT NOT NULL,
  scan_id      TEXT,
  interface    TEXT,
  started_at   TEXT,
  finished_at  TEXT,
  observed_at  TEXT NOT NULL,
  swept        INTEGER NOT NULL,
  applied      INTEGER NOT NULL,
  device_count INTEGER NOT NULL,
  new_count    INTEGER NOT NULL DEFAULT 0,
  online_count INTEGER NOT NULL DEFAULT 0,
  total_count  INTEGER NOT NULL DEFAULT 0,
  avg_rtt_ms   REAL,
  rtt_count    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_scans_router ON scans(router_id, observed_at);

CREATE TABLE probe_runs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id    TEXT NOT NULL,
  result_id   TEXT NOT NULL,
  probe_id    TEXT,
  catalog     TEXT,
  started_at  TEXT,
  finished_at TEXT,
  observed_at TEXT NOT NULL,
  targets     INTEGER NOT NULL,
  responsive  INTEGER NOT NULL,
  open_count  INTEGER NOT NULL,
  silent_baseline INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT
);
