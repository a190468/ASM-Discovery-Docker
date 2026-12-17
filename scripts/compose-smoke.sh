#!/usr/bin/env bash
# Teste de fumaça do docker-compose.yml (Definition of Done, item "compose up").
#
# 1. Faz o build das imagens (fora da contagem de tempo).
# 2. Sobe a stack e exige GET /healthz = 200 em até $TIMEOUT segundos.
# 3. Confere que o asm-agent está rodando (não saiu nem está reiniciando).
# 4. Exige que o agente pareie, conecte por WSS + mTLS e responda a um PING
#    assinado (GET /api/agents com connected=true e last_ping_ok), em até
#    $AGENT_TIMEOUT segundos.
# 5. Derruba tudo, inclusive volumes, a menos que KEEP_UP=1.
#
# Uso: scripts/compose-smoke.sh   (variáveis: TIMEOUT=60, AGENT_TIMEOUT=60, ASM_HTTP_PORT=8080, KEEP_UP=0)
set -euo pipefail

cd "$(dirname "$0")/.."

TIMEOUT="${TIMEOUT:-60}"
AGENT_TIMEOUT="${AGENT_TIMEOUT:-60}"
PORT="${ASM_HTTP_PORT:-8080}"
URL="http://127.0.0.1:${PORT}/healthz"
COMPOSE=(docker compose -f docker-compose.yml)

cleanup() {
  local code=$?
  if [[ $code -ne 0 ]]; then
    echo "::group::Logs do compose (falha)"
    "${COMPOSE[@]}" ps -a || true
    "${COMPOSE[@]}" logs --no-color || true
    echo "::endgroup::"
  fi
  if [[ "${KEEP_UP:-0}" != "1" ]]; then
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit $code
}
trap cleanup EXIT

echo "==> build"
"${COMPOSE[@]}" build

echo "==> up (limite de ${TIMEOUT}s para ${URL} responder 200)"
start=$(date +%s)
"${COMPOSE[@]}" up -d

until [[ "$(curl -s -o /dev/null -w '%{http_code}' "$URL" || true)" == "200" ]]; do
  if (( $(date +%s) - start >= TIMEOUT )); then
    echo "ERRO: ${URL} não respondeu 200 em ${TIMEOUT}s" >&2
    exit 1
  fi
  sleep 1
done
elapsed=$(( $(date +%s) - start ))
echo "OK: /healthz respondeu 200 em ${elapsed}s"
curl -s "$URL"; echo

# O agente só sobe depois do servidor saudável (depends_on). Dá alguns segundos
# para ele iniciar e confere que não saiu nem entrou em loop de restart.
sleep 5
agent_id="$("${COMPOSE[@]}" ps -q asm-agent)"
if [[ -z "$agent_id" ]]; then
  echo "ERRO: container asm-agent não existe" >&2
  exit 1
fi
read -r state restarts < <(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$agent_id")
if [[ "$state" != "running" || "$restarts" != "0" ]]; then
  echo "ERRO: asm-agent state=${state} restarts=${restarts}" >&2
  exit 1
fi
echo "OK: asm-agent rodando (restarts=0)"

AGENTS_URL="http://127.0.0.1:${PORT}/api/agents"
echo "==> agente conectado e PING assinado respondido (limite de ${AGENT_TIMEOUT}s)"
start=$(date +%s)
until curl -s "$AGENTS_URL" | jq -e '[.agents[] | select(.connected and .last_ping_ok != null)] | length >= 1' >/dev/null; do
  if (( $(date +%s) - start >= AGENT_TIMEOUT )); then
    echo "ERRO: nenhum agente conectado com PING assinado ok em ${AGENT_TIMEOUT}s" >&2
    curl -s "$AGENTS_URL" >&2 || true
    exit 1
  fi
  sleep 1
done
curl -s "$AGENTS_URL" | jq -c '.agents[]'

# Nenhum comando do servidor pode ter sido recusado pelo agente no caminho feliz.
if curl -s "$AGENTS_URL" | jq -e '[.agents[] | select(.last_rejection != null)] | length > 0' >/dev/null; then
  echo "ERRO: o agente recusou um comando do servidor" >&2
  exit 1
fi
echo "OK: agente pareado, conectado por WSS + mTLS e aceitando comandos assinados"
