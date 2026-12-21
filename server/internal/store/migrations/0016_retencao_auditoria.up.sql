-- 0016: retenção da auditoria (§6.6, Marco 2 PR 6). A aplicação continua sem
-- poder apagar linhas recentes: o trigger só deixa sair o que tem mais de
-- 2 anos (730 dias), que é o que o job diário de purga apaga.
DROP TRIGGER audit_log_no_delete;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
WHEN OLD.created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-730 days')
BEGIN SELECT RAISE(ABORT, 'audit_log é append-only (só sai depois de 2 anos)'); END;
