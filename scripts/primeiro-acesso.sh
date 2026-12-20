#!/usr/bin/env bash
# Primeiro acesso: cria o administrador da interface web no asm-server que está
# rodando pelo docker compose. Pede a senha no terminal, sem eco, duas vezes.
#
#   scripts/primeiro-acesso.sh [usuário]          (padrão: admin)
#
# Sem terminal (automação), passe a senha pela variável ASM_ADMIN_PASSWORD.
# O usuário criado é owner e tem papel admin em todas as redes. Para trocar a
# senha depois:  docker compose exec asm-server /asm-server admin reset-password --username <usuário>
set -euo pipefail

cd "$(dirname "$0")/.."
USERNAME="${1:-admin}"
# Servidor central (docker-compose.server.yml): ASM_COMPOSE_FILE=docker-compose.server.yml
COMPOSE=(docker compose -f "${ASM_COMPOSE_FILE:-docker-compose.yml}")

if ! "${COMPOSE[@]}" ps --status running --services 2>/dev/null | grep -qx asm-server; then
  echo "O asm-server não está rodando. Suba com: docker compose up -d" >&2
  exit 1
fi

if [[ -n "${ASM_ADMIN_PASSWORD:-}" ]]; then
  printf '%s\n' "$ASM_ADMIN_PASSWORD" |
    "${COMPOSE[@]}" exec -T asm-server /asm-server admin create --username "$USERNAME" --password-stdin
else
  "${COMPOSE[@]}" exec asm-server /asm-server admin create --username "$USERNAME"
fi

port="${ASM_HTTPS_PORT:-443}"
addr="https://<IP deste host>"
[[ "$port" != "443" ]] && addr="${addr}:${port}"
echo "Pronto. Entre em ${addr} com o usuário \"${USERNAME}\"."
echo "Na primeira vez o navegador avisa que o certificado não é confiável: veja no README como aceitar."
