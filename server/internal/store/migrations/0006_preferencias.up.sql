-- 0006: preferências por usuário (barra superior da interface web).
-- Chaves usadas: ui.font, ui.zoom e events.read_until.<rede> (até quando os
-- eventos do sino contam como lidos; "eventos_lidos_ate" do original).
CREATE TABLE user_prefs (
  user_id    TEXT NOT NULL REFERENCES users(id),
  key        TEXT NOT NULL,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (user_id, key)
);
