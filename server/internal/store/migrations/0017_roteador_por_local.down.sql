-- A chave volta a ser única no servidor: a repetida em outro local ganha o id
-- do roteador no fim, para não perder o registro.
DROP TABLE router_sources;
PRAGMA defer_foreign_keys = ON;
CREATE TABLE m0017_routers AS SELECT * FROM routers;
DROP TABLE routers;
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
  last_scan_at      TEXT,
  confirmed_at      TEXT
);
INSERT INTO routers (id, network_id, router_key, gateway_mac, gateway_ip, subnet_cidr, nickname, expected_dns,
  auto_scan_enabled, scan_interval_sec, created_at, last_scan_at, confirmed_at)
SELECT id, network_id, 
  CASE WHEN EXISTS (SELECT 1 FROM m0017_routers o WHERE o.router_key = m0017_routers.router_key AND o.rowid < m0017_routers.rowid)
    THEN router_key || '#' || id ELSE router_key END, gateway_mac, gateway_ip, subnet_cidr, nickname, expected_dns,
  auto_scan_enabled, scan_interval_sec, created_at, last_scan_at, confirmed_at FROM m0017_routers;
DROP TABLE m0017_routers;
