-- 0004: tira da rede do cliente o que o agente viu nas pontes de container do
-- próprio host (docker0, br-<id> das redes do compose, veth...). Até esta versão
-- o agente varria essas interfaces, e o host do agente e os containers
-- (172.17.0.1, 172.18.0.1, 172.18.0.2...) apareciam como aparelhos da LAN.
-- O agente novo não varre mais essas interfaces (proto.IsVirtualInterface); a
-- mesma lista de nomes está aqui.
--
-- O histórico é append-only, então nada é apagado: os roteadores que só foram
-- vistos por interfaces de container vão, com seus aparelhos, para uma rede
-- arquivada (invisível na interface), e os escopos deles deixam de ser
-- varridos pelo "Varrer agora".

CREATE TABLE m0004_routers AS
SELECT r.id FROM routers r
WHERE EXISTS (SELECT 1 FROM agent_scopes s WHERE s.router_id = r.id AND (interface GLOB 'docker*' OR interface GLOB 'veth*' OR interface GLOB 'virbr*' OR interface GLOB 'cni*'
       OR interface GLOB 'podman*' OR interface GLOB 'flannel*' OR interface GLOB 'cali*' OR interface GLOB 'vxlan*'
       OR interface GLOB 'weave*' OR interface GLOB 'kube-*' OR interface GLOB 'lxcbr*' OR interface GLOB 'lxdbr*'
       OR (length(interface) = 15 AND interface GLOB 'br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]')))
  AND NOT EXISTS (SELECT 1 FROM agent_scopes s WHERE s.router_id = r.id AND NOT (interface GLOB 'docker*' OR interface GLOB 'veth*' OR interface GLOB 'virbr*' OR interface GLOB 'cni*'
       OR interface GLOB 'podman*' OR interface GLOB 'flannel*' OR interface GLOB 'cali*' OR interface GLOB 'vxlan*'
       OR interface GLOB 'weave*' OR interface GLOB 'kube-*' OR interface GLOB 'lxcbr*' OR interface GLOB 'lxdbr*'
       OR (length(interface) = 15 AND interface GLOB 'br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]')));

INSERT INTO networks (id, name, notes, archived, created_at)
SELECT 'net_containers', 'Redes de container do host do agente',
       'Criada pela migration 0004: pontes do Docker vistas por agentes antigos. Não é a LAN do cliente.',
       1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE EXISTS (SELECT 1 FROM m0004_routers);

UPDATE routers SET network_id = 'net_containers' WHERE id IN (SELECT id FROM m0004_routers);
UPDATE device_approvals SET network_id = 'net_containers'
 WHERE device_id IN (SELECT d.id FROM devices d WHERE d.router_id IN (SELECT id FROM m0004_routers));
UPDATE findings SET network_id = 'net_containers'
 WHERE device_id IN (SELECT d.id FROM devices d WHERE d.router_id IN (SELECT id FROM m0004_routers));
DELETE FROM agent_scopes WHERE router_id IN (SELECT id FROM m0004_routers);

DROP TABLE m0004_routers;
