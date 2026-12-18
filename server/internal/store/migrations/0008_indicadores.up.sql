-- 0008: foto diária dos indicadores da rede (kpi_snapshots da v0.8.5,
-- Inventory.SaveKpiSnapshot). Uma linha por rede e dia (fuso do servidor,
-- variável TZ). "Visita" = dia com foto. resolved/new_count/cov_* = -1 quando
-- não há como calcular (primeira visita, nenhum aparelho online).
CREATE TABLE kpi_snapshots (
  network_id  TEXT NOT NULL REFERENCES networks(id),
  day         TEXT NOT NULL,           -- AAAA-MM-DD no fuso do servidor
  at          TEXT NOT NULL,           -- instante da foto (UTC, store.TimeFormat)
  app_version TEXT NOT NULL DEFAULT '',
  points      INTEGER NOT NULL DEFAULT 0,
  high        INTEGER NOT NULL DEFAULT 0,
  services    INTEGER NOT NULL DEFAULT 0,
  resolved    INTEGER NOT NULL DEFAULT -1,
  new_count   INTEGER NOT NULL DEFAULT -1,
  new_check   INTEGER NOT NULL DEFAULT 0,
  cov_num     INTEGER NOT NULL DEFAULT -1,
  cov_den     INTEGER NOT NULL DEFAULT -1,
  PRIMARY KEY (network_id, day)
);
