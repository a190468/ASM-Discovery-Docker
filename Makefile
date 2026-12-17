# Atalhos locais. O CI (.github/workflows/ci.yml) roda os mesmos passos.
.PHONY: test test-contract test-go test-web lint lint-go lint-web web-embed dev-web smoke images up down

GO_MODULES := proto server agent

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

smoke:
	scripts/compose-smoke.sh

images:
	docker buildx build -f server/Dockerfile --platform linux/amd64,linux/arm64 .
	docker buildx build -f agent/Dockerfile --platform linux/amd64,linux/arm64 .

up:
	docker compose up -d --build

down:
	docker compose down
