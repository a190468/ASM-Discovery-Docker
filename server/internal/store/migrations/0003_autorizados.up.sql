-- 0003: aparelhos autorizados (Marco 3). Paridade com o ASM v0.8.5 (schema v9,
-- Inventory.xojo_code: ApproveAll, SetApproval, SyncApproval, MergeAssets,
-- RejectMerge). Ver /mnt/project-files/xojo-v085/autorizados.md.

-- "Aprovar todos os atuais": a fotografia da lista aprovada com o cliente. Sem
-- linha aqui, a rede ainda não foi aprovada e nada vira "fora da lista".
CREATE TABLE baselines (
  network_id    TEXT PRIMARY KEY REFERENCES networks(id),
  approved_at   TEXT NOT NULL,
  approved_by   TEXT,              -- cliente que aprovou (texto livre)
  technician    TEXT,              -- técnico (texto livre)
  note          TEXT,
  device_count  INTEGER NOT NULL,
  actor_user_id TEXT               -- usuário da interface que registrou
);

-- Situação de cada aparelho na lista aprovada.
--   authorized: na lista; pending: apareceu depois da aprovação (achado médio);
--   unrecognized: ninguém reconhece (achado alto); removed: retirado da lista.
-- flagged_at: quando apareceu fora da lista (só pending vindo da varredura).
CREATE TABLE device_approvals (
  device_id     TEXT PRIMARY KEY REFERENCES devices(id),
  network_id    TEXT NOT NULL REFERENCES networks(id),
  status        TEXT NOT NULL CHECK (status IN ('authorized', 'pending', 'unrecognized', 'removed')),
  decided_at    TEXT NOT NULL,
  decided_by    TEXT,
  note          TEXT,
  flagged_at    TEXT,
  actor_user_id TEXT
);
CREATE INDEX idx_device_approvals_network ON device_approvals(network_id, status);

-- "São diferentes": a sugestão de mesclagem deste par não volta.
CREATE TABLE merge_rejects (
  device_a      TEXT NOT NULL,
  device_b      TEXT NOT NULL,
  decided_at    TEXT NOT NULL,
  actor_user_id TEXT,
  PRIMARY KEY (device_a, device_b)
);

-- Achados de segurança (Centro de Riscos). Nesta migration só os de
-- aparelho fora da lista e não reconhecido (rule_key not_approved); as regras
-- da Central de riscos entram depois, na mesma tabela. Um achado por
-- (rede, aparelho, regra, alvo): reabre em vez de duplicar.
-- O texto é montado na exibição, no idioma ativo; detail_json guarda os fatos.
CREATE TABLE findings (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id    TEXT NOT NULL REFERENCES networks(id),
  device_id     TEXT REFERENCES devices(id),
  rule_key      TEXT NOT NULL,
  target        TEXT NOT NULL DEFAULT '',
  severity      TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  confidence    TEXT NOT NULL,     -- certain | probable
  source        TEXT NOT NULL,     -- devices | ports | router | shodan | guest ...
  status        TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
  detail_json   TEXT,
  first_seen_at TEXT NOT NULL,
  last_seen_at  TEXT NOT NULL,
  resolved_at   TEXT
);
CREATE UNIQUE INDEX idx_findings_key ON findings(network_id, COALESCE(device_id, ''), rule_key, target);
CREATE INDEX idx_findings_status ON findings(network_id, status, severity);
