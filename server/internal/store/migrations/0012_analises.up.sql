-- 0012: Analisar aparelho com Claude (vuln_analyses da v0.8.5, Marco 5 PR 2).
-- Uma linha por envio que chegou à API da Anthropic, com sucesso ou não,
-- para a auditoria mostrar o que saiu da rede do cliente. status: ok | failed.
-- sent_text é o texto exato enviado (decisão do André, 2026-12-19): fica 90
-- dias e depois vira NULL (text_purged_at); o hash SHA-256 e o tamanho ficam.
-- candidates_json: as CVEs candidatas do NVD (id, cvss, severity).
-- result_json: a resposta do Claude já filtrada (findings só com CVEs do texto).
CREATE TABLE vuln_analyses (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id      TEXT NOT NULL,
  device_id       TEXT NOT NULL,
  analyzed_at     TEXT NOT NULL,
  user_id         TEXT,
  level           TEXT NOT NULL,
  model           TEXT NOT NULL,
  served_model    TEXT NOT NULL DEFAULT '',
  status          TEXT NOT NULL CHECK (status IN ('ok', 'failed')),
  error           TEXT,
  candidates_json TEXT NOT NULL DEFAULT '[]',
  result_json     TEXT,
  summary         TEXT NOT NULL DEFAULT '',
  applies_yes     INTEGER NOT NULL DEFAULT 0,
  applies_likely  INTEGER NOT NULL DEFAULT 0,
  cves_sent       INTEGER NOT NULL DEFAULT 0,
  sent_text       TEXT,
  sent_hash       TEXT NOT NULL,
  sent_bytes      INTEGER NOT NULL,
  private_warning TEXT,
  cost_usd        REAL NOT NULL DEFAULT 0,
  text_purged_at  TEXT
);
CREATE INDEX idx_vuln_analyses_device ON vuln_analyses(device_id, analyzed_at);
CREATE INDEX idx_vuln_analyses_at ON vuln_analyses(analyzed_at);

-- Respostas do NVD por busca, guardadas 7 dias (CacheGet "nvd:" do original).
CREATE TABLE nvd_cache (
  query      TEXT PRIMARY KEY,
  fetched_at TEXT NOT NULL,
  body       TEXT NOT NULL
);
