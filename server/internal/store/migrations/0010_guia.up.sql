-- 0010: verificações concluídas do Guia do técnico (guide_done_* da v0.8.5).
-- Uma linha por "Concluir verificação". snapshot_json é a foto das 6 etapas,
-- dos 10 critérios e da borda da rede no momento da conclusão, com os textos
-- em PT e EN: é o que o relatório A4 imprime (decisão do André, 2026-12-19),
-- para um documento assinado não mudar se for reimpresso depois.
-- Pulos de etapa e a marcação "senhas de fábrica trocadas" ficam em settings,
-- como no original (guide_skip.<rede>, guide_mark_senhas.<rede>).
CREATE TABLE guide_runs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id    TEXT NOT NULL REFERENCES networks(id),
  done_at       TEXT NOT NULL,
  user_id       TEXT,
  username      TEXT NOT NULL,
  technician    TEXT NOT NULL DEFAULT '',
  client        TEXT NOT NULL DEFAULT '',
  ok_count      INTEGER NOT NULL,
  total         INTEGER NOT NULL,
  exceptions    TEXT NOT NULL DEFAULT '',
  reason        TEXT NOT NULL DEFAULT '',
  snapshot_json TEXT NOT NULL
);
CREATE INDEX idx_guide_runs_net ON guide_runs(network_id, id);
