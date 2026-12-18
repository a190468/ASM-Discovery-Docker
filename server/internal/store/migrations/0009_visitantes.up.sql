-- 0009: testes de isolamento da rede de visitantes (isolation_tests da v0.8.5).
-- Um registro por teste que rodou até o fim (inclusive o inconclusivo, para a
-- tela mostrar o que aconteceu). details_json = linha por alvo, com o veredito.
CREATE TABLE isolation_tests (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id        TEXT NOT NULL REFERENCES networks(id),
  agent_id          TEXT,
  test_id           TEXT NOT NULL,
  guest_name        TEXT NOT NULL DEFAULT '',
  interface         TEXT NOT NULL DEFAULT '',
  guest_subnet      TEXT NOT NULL DEFAULT '',
  guest_gateway_mac TEXT NOT NULL DEFAULT '',
  started_at        TEXT NOT NULL,
  finished_at       TEXT NOT NULL,
  result            TEXT NOT NULL CHECK (result IN ('isolated', 'leaks', 'inconclusive')),
  tested            INTEGER NOT NULL,
  reachable         INTEGER NOT NULL,
  same_subnet       INTEGER NOT NULL DEFAULT 0,
  details_json      TEXT NOT NULL
);
CREATE INDEX idx_isolation_tests_net ON isolation_tests(network_id, id);
