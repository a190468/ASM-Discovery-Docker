#!/usr/bin/env bash
# Teste de fumaça do docker-compose.yml (Definition of Done, item "compose up").
#
# 1. Faz o build das imagens (fora da contagem de tempo).
# 2. Sobe a stack e exige GET https://.../healthz = 200 em até $TIMEOUT segundos.
#    Confere o HTTPS: a porta HTTP só redireciona, o certificado autoassinado
#    cobre 127.0.0.1 e localhost (curl valida com ele como raiz) e o cookie de
#    sessão sai Secure.
# 3. Confere que o asm-agent está rodando (não saiu nem está reiniciando).
# 4. Cria o administrador (scripts/primeiro-acesso.sh), confere que a API
#    recusa quem não tem sessão e faz login.
# 5. Exige que o agente pareie, conecte por WSS + mTLS e responda a um PING
#    assinado (GET /api/agents com connected=true e last_ping_ok), em até
#    $AGENT_TIMEOUT segundos.
# 6. Reinicia o asm-server e exige o mesmo certificado (guardado no volume).
# 7. Derruba tudo, inclusive volumes, a menos que KEEP_UP=1.
#
# Uso: scripts/compose-smoke.sh
#   (variáveis: TIMEOUT=60, AGENT_TIMEOUT=60, ASM_HTTPS_PORT=443, ASM_HTTP_PORT=80, KEEP_UP=0)
set -euo pipefail

cd "$(dirname "$0")/.."

TIMEOUT="${TIMEOUT:-60}"
AGENT_TIMEOUT="${AGENT_TIMEOUT:-60}"
HTTPS_PORT="${ASM_HTTPS_PORT:-443}"
HTTP_PORT="${ASM_HTTP_PORT:-80}"
BASE="https://127.0.0.1:${HTTPS_PORT}"
URL="${BASE}/healthz"
COMPOSE=(docker compose -f docker-compose.yml)

TMP="$(mktemp -d)"
JAR="${TMP}/cookies"
CERT="${TMP}/server.pem"
cleanup() {
  local code=$?
  rm -rf "$TMP"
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

until [[ "$(curl -sk -o /dev/null -w '%{http_code}' "$URL" || true)" == "200" ]]; do
  if (( $(date +%s) - start >= TIMEOUT )); then
    echo "ERRO: ${URL} não respondeu 200 em ${TIMEOUT}s" >&2
    exit 1
  fi
  sleep 1
done
elapsed=$(( $(date +%s) - start ))
echo "OK: /healthz respondeu 200 em ${elapsed}s (HTTPS)"
curl -sk "$URL"; echo

echo "==> HTTPS"
# Certificado que o servidor apresenta; com ele como única raiz, o curl valida a
# cadeia e o nome: prova que a SAN cobre 127.0.0.1 e localhost.
server_cert() {
  openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost </dev/null 2>/dev/null |
    openssl x509 -outform PEM
}
server_cert >"$CERT"
FP1="$(openssl x509 -in "$CERT" -noout -fingerprint -sha256)"
echo "certificado: ${FP1}"
for host in 127.0.0.1 localhost; do
  if ! curl -sf --cacert "$CERT" --resolve "localhost:${HTTPS_PORT}:127.0.0.1" \
      "https://${host}:${HTTPS_PORT}/healthz" >/dev/null; then
    echo "ERRO: o certificado não vale para ${host}" >&2
    openssl x509 -in "$CERT" -noout -text >&2 || true
    exit 1
  fi
done
echo "OK: certificado autoassinado vale para 127.0.0.1 e localhost"
read -r code location < <(curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  "http://127.0.0.1:${HTTP_PORT}/login?x=1")
want_location="https://127.0.0.1/login?x=1"
[[ "$HTTPS_PORT" != "443" ]] && want_location="https://127.0.0.1:${HTTPS_PORT}/login?x=1"
if [[ "$code" != "307" || "$location" != "$want_location" ]]; then
  echo "ERRO: a porta HTTP deveria redirecionar para ${want_location} (veio ${code} ${location})" >&2
  exit 1
fi
if [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${HTTP_PORT}/healthz")" == "200" ]]; then
  echo "ERRO: a porta HTTP serviu conteúdo em vez de redirecionar" >&2
  exit 1
fi
echo "OK: a porta HTTP só redireciona para ${want_location%/login*}"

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

AGENTS_URL="${BASE}/api/agents"

echo "==> primeiro acesso e login"
if [[ "$(curl -sk -o /dev/null -w '%{http_code}' "$AGENTS_URL")" != "401" ]]; then
  echo "ERRO: /api/agents respondeu sem sessão (esperava 401)" >&2
  exit 1
fi
SMOKE_PASSWORD="smoke-$(date +%s)-$RANDOM"
ASM_ADMIN_PASSWORD="$SMOKE_PASSWORD" scripts/primeiro-acesso.sh smoke >/dev/null
code="$(curl -sk -o /dev/null -D "${TMP}/headers" -w '%{http_code}' -c "$JAR" -H 'Content-Type: application/json' \
  --data "{\"username\":\"smoke\",\"password\":\"${SMOKE_PASSWORD}\"}" "${BASE}/api/auth/login")"
if [[ "$code" != "200" ]]; then
  echo "ERRO: login do administrador recém-criado devolveu ${code}" >&2
  exit 1
fi
if ! grep -i '^set-cookie:' "${TMP}/headers" | grep -qi '; *secure'; then
  echo "ERRO: o cookie de sessão não saiu Secure" >&2
  grep -i '^set-cookie:' "${TMP}/headers" >&2 || true
  exit 1
fi
echo "OK: administrador criado e login com cookie de sessão Secure"
api() { curl -sk -b "$JAR" "$@"; }

echo "==> agente conectado e PING assinado respondido (limite de ${AGENT_TIMEOUT}s)"
start=$(date +%s)
until api "$AGENTS_URL" | jq -e '[.agents[] | select(.connected and .last_ping_ok != null)] | length >= 1' >/dev/null; do
  if (( $(date +%s) - start >= AGENT_TIMEOUT )); then
    echo "ERRO: nenhum agente conectado com PING assinado ok em ${AGENT_TIMEOUT}s" >&2
    api "$AGENTS_URL" >&2 || true
    exit 1
  fi
  sleep 1
done
api "$AGENTS_URL" | jq -c '.agents[]'

# Nenhum comando do servidor pode ter sido recusado pelo agente no caminho feliz.
if api "$AGENTS_URL" | jq -e '[.agents[] | select(.last_rejection != null)] | length > 0' >/dev/null; then
  echo "ERRO: o agente recusou um comando do servidor" >&2
  exit 1
fi
echo "OK: agente pareado, conectado por WSS + mTLS e aceitando comandos assinados"

echo "==> o certificado sobrevive a um restart do asm-server"
"${COMPOSE[@]}" restart asm-server >/dev/null
start=$(date +%s)
until [[ "$(curl -sk -o /dev/null -w '%{http_code}' "$URL" || true)" == "200" ]]; do
  if (( $(date +%s) - start >= TIMEOUT )); then
    echo "ERRO: ${URL} não voltou em ${TIMEOUT}s depois do restart" >&2
    exit 1
  fi
  sleep 1
done
FP2="$(server_cert | openssl x509 -noout -fingerprint -sha256)"
if [[ "$FP1" != "$FP2" ]]; then
  echo "ERRO: o certificado mudou depois do restart (${FP1} -> ${FP2})" >&2
  exit 1
fi
echo "OK: mesmo certificado depois do restart"
