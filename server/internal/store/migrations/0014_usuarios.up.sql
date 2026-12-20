-- Usuários e acesso (tela do dono do servidor): quem o dono cria ou tem a
-- senha redefinida por ele entra uma vez e troca a senha antes de usar o app.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
