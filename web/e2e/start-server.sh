#!/usr/bin/env bash
# Sobe o asm-server para o E2E: compila a SPA, embute no servidor, grava o
# banco de demonstração (asm-devseed) e inicia sem listener de agentes. A
# interface sobe em HTTPS, como em produção, com o certificado autoassinado.
# NVD, catálogo KEV e API da Anthropic apontam para um servidor falso local (e2e/fake-ai.mjs):
# o E2E nunca sai para a rede.
# Uso: bash e2e/start-server.sh [porta]   (chamado pelo playwright.config.ts)
set -euo pipefail

PORT="${1:-18080}"
WEB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SERVER_DIR="$WEB_DIR/../server"
DATA_DIR="$(mktemp -d)"
FAKE_PORT="${E2E_FAKE_AI_PORT:-$((PORT + 19))}"
node "$WEB_DIR/e2e/fake-ai.mjs" "$FAKE_PORT" &
FAKE_PID=$!
trap 'kill "$FAKE_PID" 2>/dev/null; rm -rf "$DATA_DIR"' EXIT

cd "$WEB_DIR"
npm run build >/dev/null
rm -rf "$SERVER_DIR/internal/webui/dist/assets"
cp -R dist/. "$SERVER_DIR/internal/webui/dist/"

cd "$SERVER_DIR"
go build -o "$DATA_DIR/asm-server" ./cmd/server
go build -o "$DATA_DIR/asm-devseed" ./cmd/asm-devseed
printf '%s\n' "${E2E_PASSWORD:-senha-e2e-123}" | "$DATA_DIR/asm-devseed" --data-dir "$DATA_DIR" --username "${E2E_USER:-admin}"

ASM_ANTHROPIC_BASE_URL="${E2E_ANTHROPIC_BASE_URL:-http://127.0.0.1:$FAKE_PORT}" ASM_NVD_BASE_URL="http://127.0.0.1:$FAKE_PORT" ASM_KEV_URL="http://127.0.0.1:$FAKE_PORT/kev.json" ASM_CVE_RECORD_URL="http://127.0.0.1:$FAKE_PORT/cves" ASM_EPSS_URL="http://127.0.0.1:$FAKE_PORT/epss.csv.gz" ASM_HTTPS_ADDR="127.0.0.1:$PORT" ASM_HTTP_ADDR=off ASM_WEB_TLS_DIR="$DATA_DIR/tls-proprio" ASM_AGENT_ADDR=off ASM_DATA_DIR="$DATA_DIR" ASM_LOG_LEVEL=warn \
  "$DATA_DIR/asm-server" serve
