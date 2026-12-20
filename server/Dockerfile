# syntax=docker/dockerfile:1
#
# Imagem do asm-server (API + SPA embutida). Build a partir da raiz do repositório:
#   docker buildx build -f server/Dockerfile --platform linux/amd64,linux/arm64 .
#
# Os estágios de build rodam na arquitetura da máquina ($BUILDPLATFORM) e fazem
# cross-compile, então o build multi-arch não depende de emulação QEMU.

ARG GO_VERSION=1.27
ARG NODE_VERSION=24

FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
# O módulo do servidor usa o contrato em ../proto (replace no go.mod).
WORKDIR /src/server
COPY proto/ /src/proto/
COPY server/go.* ./
RUN go mod download
COPY server/ ./
COPY --from=web /web/dist/ ./internal/webui/dist/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w \
        -X github.com/a190468/asm-discovery-docker/server/internal/buildinfo.Version=${VERSION} \
        -X github.com/a190468/asm-discovery-docker/server/internal/buildinfo.Commit=${COMMIT}" \
      -o /out/asm-server ./cmd/server
# Diretórios dos volumes, já com o dono do processo: um volume nomeado vazio
# herda dono e modo do diretório da imagem na primeira montagem.
RUN install -d -m 0700 /out/data && install -d -m 0755 /out/bootstrap

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="asm-server" \
      org.opencontainers.image.source="https://github.com/a190468/ASM-Discovery-Docker" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/asm-server /asm-server
COPY LICENSE NOTICE TRADEMARKS.md /licenses/
COPY proto/oui/data/LICENSE.oui-data /licenses/oui-data.LICENSE
COPY --from=build --chown=10001:10001 /out/data /var/lib/asm-server
COPY --from=build --chown=10001:10001 /out/bootstrap /var/lib/asm-bootstrap
# UID 10001, sem privilégios especiais (ARCHITECTURE.md §6.1).
USER 10001:10001
ENV ASM_HTTP_ADDR=:8080 \
    ASM_HTTPS_ADDR=:9443 \
    ASM_AGENT_ADDR=:8443 \
    ASM_DATA_DIR=/var/lib/asm-server
# 9443: interface web e API em HTTPS. 8080: só redireciona para o HTTPS.
# 8443: WSS + mTLS dos agentes. Certificado próprio: monte em /etc/asm-server/tls.
EXPOSE 9443 8080 8443
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/asm-server", "healthcheck"]
ENTRYPOINT ["/asm-server"]
CMD ["serve"]
