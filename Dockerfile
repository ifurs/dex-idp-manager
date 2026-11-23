# Static binary on distroless: no shell, no package manager, no OS packages.
# Base images are pinned by digest (multi-arch index); Dependabot updates them.
ARG GO_IMAGE=golang:1.27.4-trixie@sha256:f18c3d73a184fb0582828510722e723b63a93f7188d11dd223d9be6f6880e65d
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:d62067879de890a1def9da0e7766b7d20810a5e5555cef8506b752437d7a3e88

# build on the native platform and cross-compile, which is much faster than emulation
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download -x > /dev/null
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/dex-idp-manager ./cmd/dex-idp-manager

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/dex-idp-manager /dex-idp-manager
# uid 65532 (nonroot), the image needs no write access
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/dex-idp-manager"]
