# syntax=docker/dockerfile:1

# Release images. Build one with --target control-plane or --target agent.

# The web UI is plain static files, so it builds once on the build machine's
# platform. Install scripts stay disabled.
FROM --platform=$BUILDPLATFORM node:26.15.0-alpine3.24@sha256:5ad993aa6dbdfde1ee44f2e9d3cfba127e9985815965d4269b7ade77b54a8392 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web ./
RUN npm run build

# The builders run on the build machine's platform and cross-compile for
# the target platform, so multi-platform builds need no emulation. Each image
# compiles only its own binary; the build cache mount lets a second image
# built on the same machine reuse the packages they share.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH

FROM builder AS build-control-plane
# the control plane embeds the UI build
COPY --from=web /src/internal/webui/dist/app ./internal/webui/dist/app
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
        -ldflags="-s -w -X github.com/cruxstack/k8s-sealed-secrets-sealer/internal/version.Version=${VERSION}" \
        -o /out/server ./cmd/server

FROM builder AS build-agent
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
        -ldflags="-s -w -X github.com/cruxstack/k8s-sealed-secrets-sealer/internal/version.Version=${VERSION}" \
        -o /out/agent ./cmd/agent

# static, CA certificates, no shell; runs as uid 65532
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS control-plane
COPY --from=build-control-plane /out/server /server
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/server"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS agent
COPY --from=build-agent /out/agent /agent
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/agent"]
