-- 0013: agentes remotos (Marco 2, PR 1). ARCHITECTURE.md §4.3 e §6.7.
--
-- Tokens de pareamento emitidos pela interface ("Adicionar agente"). Até aqui o
-- único token era o do bootstrap standalone, só em memória. Aqui fica só o
-- SHA-256 do token: um banco vazado não pareia agentes. Cada token vale uma vez,
-- tem prazo e já diz em qual rede (local) o agente vai entrar.
CREATE TABLE pairing_tokens (
  id            TEXT PRIMARY KEY,
  token_hash    TEXT NOT NULL UNIQUE,
  network_id    TEXT NOT NULL REFERENCES networks(id),
  label         TEXT,
  created_by    TEXT REFERENCES users(id),
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  used_at       TEXT,
  used_by_agent TEXT,
  revoked_at    TEXT
);
CREATE INDEX idx_pairing_tokens_network ON pairing_tokens(network_id);

-- Agente removido pela interface: o certificado dele deixa de valer no
-- listener de agentes. A linha fica (histórico e auditoria apontam para ela).
ALTER TABLE agents ADD COLUMN revoked_at TEXT;
