-- 0002: login local, RBAC por rede e resumo por varredura (interface web do
-- Marco 1). ARCHITECTURE.md §3.1, §5 e §6.3.

-- Usuários locais. password_hash é Argon2id em formato PHC
-- ($argon2id$v=19$m=...,t=...,p=...$sal$hash). is_owner = papel global que
-- administra usuários e o servidor; não dá acesso a dados de rede por si só.
CREATE TABLE users (
  id              TEXT PRIMARY KEY,
  username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash   TEXT NOT NULL,
  is_owner        INTEGER NOT NULL DEFAULT 0,
  disabled        INTEGER NOT NULL DEFAULT 0,
  -- Bloqueio progressivo (§6.3): falhas seguidas e até quando o login fica bloqueado.
  failed_logins   INTEGER NOT NULL DEFAULT 0,
  locked_until    TEXT,
  created_at      TEXT NOT NULL,
  last_login_at   TEXT
);

-- Papel do usuário em cada rede. Toda consulta da API passa por aqui.
CREATE TABLE role_bindings (
  user_id    TEXT NOT NULL REFERENCES users(id),
  network_id TEXT NOT NULL REFERENCES networks(id),
  role       TEXT NOT NULL CHECK (role IN ('admin', 'technician', 'viewer')),
  granted_at TEXT NOT NULL,
  granted_by TEXT,
  PRIMARY KEY (user_id, network_id)
);
CREATE INDEX idx_role_bindings_network ON role_bindings(network_id);

-- Sessões da interface web. O cookie HttpOnly leva um token aleatório; aqui
-- fica só o SHA-256 dele, para um banco vazado não abrir sessões. Sessão no
-- banco (e não JWT) para o logout e a desativação do usuário valerem na hora.
CREATE TABLE sessions (
  token_hash   TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id),
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  source_ip    TEXT,
  user_agent   TEXT
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

-- A auditoria passa a ser append-only também para DELETE (a purga de 2 anos
-- virá por job, que derruba e recria este trigger na própria transação).
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log é append-only'); END;
CREATE INDEX idx_audit_network ON audit_log(network_id, created_at);

-- Resumo por varredura para os cartões e sparklines (scans v2 do original):
-- tipos distintos entre os aparelhos online e portas abertas no roteador.
ALTER TABLE scans ADD COLUMN type_count INTEGER;
ALTER TABLE scans ADD COLUMN open_ports INTEGER;
