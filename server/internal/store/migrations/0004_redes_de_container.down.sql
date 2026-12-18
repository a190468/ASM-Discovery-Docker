-- Desfaz 0004: os roteadores das pontes de container voltam para a rede
-- padrão. Os escopos removidos não voltam (o agente novo não varre mais essas
-- interfaces); o migrate faz o backup .bak antes.
UPDATE routers SET network_id = 'net_default' WHERE network_id = 'net_containers';
UPDATE device_approvals SET network_id = 'net_default' WHERE network_id = 'net_containers';
UPDATE findings SET network_id = 'net_default' WHERE network_id = 'net_containers';
DELETE FROM role_bindings WHERE network_id = 'net_containers';
DELETE FROM networks WHERE id = 'net_containers';
