// Package proto define o contrato versionado do protocolo agente ↔ servidor.
//
// Todas as mensagens trafegam como JSON num WebSocket (WSS + mTLS) aberto pelo
// agente. Cada mensagem é um Envelope; o conteúdo específico do tipo vai em
// Payload. Comandos do servidor (POLICY, PING, RUN_SCAN, EXEC_ACTIVE_CHECK) são
// assinados com Ed25519 por uma chave de comando separada da chave TLS
// (docs/ARCHITECTURE.md §6.2). A especificação legível está em proto/README.md.
//
// Este módulo não tem dependências externas e é usado pelo server/ e pelo agent/,
// para que os dois lados compilem contra o mesmo contrato.
package proto
