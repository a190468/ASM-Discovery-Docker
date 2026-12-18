-- 0007: última verificação do roteador (ROUTER_CHECK, RouterChecker da
-- v0.8.5, que guardava o resumo em settings router_<rede>). Uma linha por
-- roteador; data_json é o ROUTER_RESULT do agente como chegou (a
-- classificação do DNS é feita na leitura, porque a lista de DNS esperados
-- do técnico, routers.expected_dns, pode mudar depois).
CREATE TABLE router_checks (
  router_id  TEXT PRIMARY KEY REFERENCES routers(id),
  network_id TEXT NOT NULL REFERENCES networks(id),
  agent_id   TEXT,
  result_id  TEXT NOT NULL,
  checked_at TEXT NOT NULL, -- observed_at do resultado (relógio do agente)
  data_json  TEXT NOT NULL
);
