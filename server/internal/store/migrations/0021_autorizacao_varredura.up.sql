-- Autorização da varredura: antes da primeira varredura de uma rede alguém
-- declara quem autorizou. Uma linha por rede vista pelos agentes de um local
-- (router_key, a mesma chave de routers); cada resposta também vai para a
-- auditoria, que é só de acréscimo.
CREATE TABLE scan_authorizations (
  network_id    TEXT NOT NULL REFERENCES networks(id), -- local do agente
  router_key    TEXT NOT NULL,
  -- pending: aguarda resposta; authorized; denied: negada ou retirada;
  -- legacy: já era varrida antes desta versão, sem registro de quem autorizou.
  status        TEXT NOT NULL CHECK (status IN ('pending','authorized','denied','legacy')),
  subnet_cidr   TEXT,
  gateway_ip    TEXT,
  gateway_mac   TEXT,
  interface     TEXT,
  vlan_id       INTEGER,
  agent_id      TEXT REFERENCES agents(id),
  basis         TEXT CHECK (basis IN ('own','written','verbal')),
  authorized_by TEXT,             -- quem autorizou (nome e cargo)
  reference     TEXT,             -- contrato, e-mail, chamado
  ai_allowed    INTEGER,          -- enviar dados à Anthropic; NULL = não perguntado
  created_at    TEXT NOT NULL,
  decided_at    TEXT,
  decided_by    TEXT,             -- usuário do ASM que respondeu
  actor_user_id TEXT,
  PRIMARY KEY (network_id, router_key)
);

-- O que já era varrido continua, também o roteador movido para outro local,
-- que segue com o agente da origem. Agente removido (rede importada) não conta.
INSERT INTO scan_authorizations (network_id, router_key, status, subnet_cidr, gateway_ip, gateway_mac, interface, vlan_id, agent_id, created_at)
SELECT a.network_id, r.router_key, 'legacy', r.subnet_cidr, r.gateway_ip, r.gateway_mac, s.interface, s.vlan_id, a.id, MIN(r.created_at)
FROM agent_scopes s JOIN agents a ON a.id = s.agent_id AND a.revoked_at IS NULL JOIN routers r ON r.id = s.router_id
WHERE a.network_id = r.network_id OR EXISTS (SELECT 1 FROM router_sources o WHERE o.router_id = r.id AND o.network_id = a.network_id)
GROUP BY a.network_id, r.router_key;
