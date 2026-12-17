-- Desfaz 0002. Usuários, papéis e sessões somem: o migrate faz o backup .bak antes.
ALTER TABLE scans DROP COLUMN open_ports;
ALTER TABLE scans DROP COLUMN type_count;
DROP INDEX idx_audit_network;
DROP TRIGGER audit_log_no_delete;
DROP TABLE sessions;
DROP TABLE role_bindings;
DROP TABLE users;
