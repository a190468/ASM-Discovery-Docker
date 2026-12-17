# proto/

Contrato versionado do protocolo agente ↔ servidor (ver docs/ARCHITECTURE.md §6.2 e §6.5).

Vazio neste esqueleto. O PR "protocolo WSS e assinatura de comandos" do Marco 1 define aqui
o envelope `{type, proto, id, ts, sig, payload}`, as mensagens `HELLO`, `POLICY`,
`RUN_SCAN`, `RESULT`, `ACK` e os testes de contrato (`TestContract*`).
