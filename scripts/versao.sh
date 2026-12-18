#!/bin/sh
# Imprime ASM_VERSION e ASM_COMMIT do checkout atual, no formato de .env:
#   ASM_VERSION=v0.2.0-3-gabc1234   (git describe, com tag)
#   ASM_VERSION=0.0.0-dev.142       (sem tag: número de commits)
#   ASM_COMMIT=abc1234              (+ "-dirty" com alterações não commitadas)
# Fora de um repositório git, devolve dev/unknown.
set -eu
cd "$(dirname "$0")/.."
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "ASM_VERSION=dev"
  echo "ASM_COMMIT=unknown"
  exit 0
fi
dirty=""
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  dirty="-dirty"
fi
if version=$(git describe --tags --abbrev=7 2>/dev/null); then
  :
else
  version="0.0.0-dev.$(git rev-list --count HEAD)"
fi
echo "ASM_VERSION=${version}${dirty}"
echo "ASM_COMMIT=$(git rev-parse --short=7 HEAD)${dirty}"
