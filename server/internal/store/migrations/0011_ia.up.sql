-- 0011: Consumo da API da Anthropic (api_usage da v0.8.5, Marco 5 PR 1).
-- Uma linha por uso ("analise" ou "scan"), aberta no envio e somada a cada
-- resposta, porque recusa e corte também são cobrados. Só contam no Consumo
-- as linhas que tiveram resposta (tokens > 0), como no original.
-- network_id e asset_id ficam sem chave estrangeira: o gasto continua
-- registrado mesmo se a rede ou o aparelho saírem do banco.
-- A chave da API e o liga/desliga ficam em settings (ai.key cifrada com
-- AES-256-GCM pelo ASM_MASTER_KEY, ai.enabled).
CREATE TABLE api_usage (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  at            TEXT NOT NULL,
  kind          TEXT NOT NULL CHECK (kind IN ('analise', 'scan')),
  network_id    TEXT,
  asset_id      TEXT,
  device_name   TEXT NOT NULL DEFAULT '',
  model         TEXT NOT NULL DEFAULT '',
  user_id       TEXT,
  input_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd      REAL NOT NULL DEFAULT 0
);
CREATE INDEX idx_api_usage_at ON api_usage(at);
CREATE INDEX idx_api_usage_net ON api_usage(network_id, at);
