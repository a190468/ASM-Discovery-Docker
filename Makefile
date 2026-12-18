# Atalhos locais. O CI (.github/workflows/ci.yml) roda os mesmos passos.
.PHONY: test test-contract test-go test-web lint lint-go lint-web web-embed dev-web dev-demo test-e2e smoke images up down version

GO_MODULES := proto server agent

# Versão e commit gravados nas imagens (scripts/versao.sh). Dá para forçar:
# make up ASM_VERSION=v1.0.0 ASM_COMMIT=abc1234
ASM_VERSION ?= $(shell scripts/versao.sh | sed -n 's/^ASM_VERSION=//p')
ASM_COMMIT ?= $(shell scripts/versao.sh | sed -n 's/^ASM_COMMIT=//p')
export ASM_VERSION ASM_COMMIT

test: test-go test-web

test-go:
	@for m in $(GO_MODULES); do (cd $$m && go test -race -count=1 ./...) || exit 1; done

test-web:
	cd web && npm test

# Só os testes de contrato do protocolo (TestContract*), nos três módulos.
test-contract:
	@for m in $(GO_MODULES); do (cd $$m && go test -count=1 -run '^TestContract' ./...) || exit 1; done

lint: lint-go lint-web

lint-go:
	@for m in $(GO_MODULES); do \
	  (cd $$m && test -z "$$(gofmt -l .)" && go vet ./... && golangci-lint run ./...) || exit 1; \
	done

lint-web:
	cd web && npm run typecheck

# Compila a SPA e copia para o embed do servidor (só para `go run` local).
# Assets de builds anteriores ficam em server/internal/webui/dist/ (ignorado pelo git).
web-embed:
	cd web && npm run build
	cp -R web/dist/. server/internal/webui/dist/

dev-web:
	cd web && npm run dev

# Servidor com a SPA e uma rede de demonstração (sem agente), em http://127.0.0.1:8080.
# Fica em HTTP puro (ASM_HTTPS_ADDR=off) só para o proxy do `make dev-web`; o produto é só HTTPS.
# Usuário admin, senha senha-demo-123. O banco fica em /tmp/asm-demo.
dev-demo: web-embed
	mkdir -p /tmp/asm-demo
	cd server && printf 'senha-demo-123\n' | go run ./cmd/asm-devseed --data-dir /tmp/asm-demo --username admin
	cd server && ASM_HTTP_ADDR=127.0.0.1:8080 ASM_HTTPS_ADDR=off ASM_AGENT_ADDR=off ASM_DATA_DIR=/tmp/asm-demo go run ./cmd/server

# E2E Playwright (login + lista de aparelhos). Precisa de Go, Node e do Chromium do Playwright.
test-e2e:
	cd web && npm run e2e

smoke:
	scripts/compose-smoke.sh

images:
	docker buildx build -f server/Dockerfile --platform linux/amd64,linux/arm64 \
	  --build-arg VERSION=$(ASM_VERSION) --build-arg COMMIT=$(ASM_COMMIT) .
	docker buildx build -f agent/Dockerfile --platform linux/amd64,linux/arm64 \
	  --build-arg VERSION=$(ASM_VERSION) --build-arg COMMIT=$(ASM_COMMIT) .

# Mostra a versão e o commit que o próximo build vai gravar.
version:
	@echo "ASM_VERSION=$(ASM_VERSION)"; echo "ASM_COMMIT=$(ASM_COMMIT)"

# Host com systemd-resolved: o agente lê o DNS real em /run/systemd/resolve.
ASM_RESOLVED_DIR ?= $(shell test -f /run/systemd/resolve/resolv.conf && echo /run/systemd/resolve)
ifneq ($(ASM_RESOLVED_DIR),)
export ASM_RESOLVED_DIR
endif

up:
	docker compose up -d --build

down:
	docker compose down
