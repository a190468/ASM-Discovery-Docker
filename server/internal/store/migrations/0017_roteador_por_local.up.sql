-- 0017: a identificação do roteador (router_key) passa a ser única por local.
-- Antes era única no servidor: dois clientes com a mesma sub-rede sem MAC de
-- gateway, ou com o mesmo MAC virtual (VRRP), viravam um roteador só, e um
-- agente podia escrever no inventário de outro local.
--
-- O SQLite não troca um UNIQUE no lugar, então a tabela é refeita. Com as
-- chaves estrangeiras adiadas, quem aponta para routers é conferido no commit.
PRAGMA defer_foreign_keys = ON;
CREATE TABLE m0017_routers AS SELECT * FROM routers;
DROP TABLE routers;
CREATE TABLE routers (
  id                TEXT PRIMARY KEY,
  network_id        TEXT NOT NULL REFERENCES networks(id),
  router_key        TEXT NOT NULL,
  gateway_mac       TEXT,
  gateway_ip        TEXT,
  subnet_cidr       TEXT,
  nickname          TEXT,
  expected_dns      TEXT,
  auto_scan_enabled INTEGER NOT NULL DEFAULT 1,
  scan_interval_sec INTEGER,
  created_at        TEXT NOT NULL,
  last_scan_at      TEXT,
  confirmed_at      TEXT,
  UNIQUE (network_id, router_key)
);
INSERT INTO routers (id, network_id, router_key, gateway_mac, gateway_ip, subnet_cidr, nickname, expected_dns,
  auto_scan_enabled, scan_interval_sec, created_at, last_scan_at, confirmed_at)
SELECT id, network_id, router_key, gateway_mac, gateway_ip, subnet_cidr, nickname, expected_dns,
  auto_scan_enabled, scan_interval_sec, created_at, last_scan_at, confirmed_at FROM m0017_routers;
DROP TABLE m0017_routers;

-- Locais cujos agentes podem alimentar um roteador que hoje é de outro local.
-- Só "Mover para outra rede" (ação de admin) grava aqui.
CREATE TABLE router_sources (
  router_id  TEXT NOT NULL REFERENCES routers(id),
  network_id TEXT NOT NULL REFERENCES networks(id),
  PRIMARY KEY (router_id, network_id)
);

-- Roteadores já movidos: vale o local de origem que está no evento da mudança.
INSERT INTO router_sources (router_id, network_id)
SELECT DISTINCT r.id, a.network_id FROM routers r
JOIN agent_scopes s ON s.router_id = r.id
JOIN agents a ON a.id = s.agent_id AND a.network_id <> r.network_id
JOIN network_events e ON e.router_id = r.id AND e.kind = 'router_moved_in'
  AND substr(e.detail, 1, length(a.network_id) + 1) = a.network_id || ' ';

-- Agente ligado ao roteador de outro local sem ninguém ter movido: era a
-- mistura que esta migration corrige. Na próxima varredura ele cria o roteador
-- no próprio local. Os aparelhos já misturados ficam onde estão.
DELETE FROM agent_scopes WHERE EXISTS (
  SELECT 1 FROM routers r JOIN agents a ON a.id = agent_scopes.agent_id
  WHERE r.id = agent_scopes.router_id AND a.network_id <> r.network_id
    AND NOT EXISTS (SELECT 1 FROM router_sources o WHERE o.router_id = r.id AND o.network_id = a.network_id));
