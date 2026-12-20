# syntax=docker/dockerfile:1
#
# Imagem do asm-agent. Build a partir da raiz do repositório:
#   docker buildx build -f agent/Dockerfile --platform linux/amd64,linux/arm64 .

ARG GO_VERSION=1.27

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
# O módulo do agente usa o contrato em ../proto (replace no go.mod).
WORKDIR /src/agent
COPY proto/ /src/proto/
COPY agent/go.* ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w \
        -X github.com/a190468/asm-discovery-docker/agent/internal/buildinfo.Version=${VERSION} \
        -X github.com/a190468/asm-discovery-docker/agent/internal/buildinfo.Commit=${COMMIT}" \
      -o /out/asm-agent ./cmd/agent

FROM gcr.io/distroless/static-debian12
LABEL org.opencontainers.image.title="asm-agent" \
      org.opencontainers.image.source="https://github.com/a190468/ASM-Discovery-Docker" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/asm-agent /asm-agent
# A base OUI embutida no binário vem do pacote oui-data (BSD-2-Clause), cuja nota de
# copyright acompanha a distribuição binária.
COPY LICENSE NOTICE TRADEMARKS.md /licenses/
COPY proto/oui/data/LICENSE.oui-data /licenses/oui-data.LICENSE
# O agente roda como UID 0 dentro do container, mas com cap_drop: [ALL] e
# cap_add: [NET_RAW] no compose (ARCHITECTURE.md §6.1). Um usuário não-root não
# recebe NET_RAW efetiva sem capability de arquivo, e no-new-privileges impede
# justamente esse ganho; por isso root sem capabilities extras é o arranjo
# menos privilegiado que ainda permite ARP sweep e ICMP raw.
USER 0:0
ENTRYPOINT ["/asm-agent"]
CMD ["run"]
