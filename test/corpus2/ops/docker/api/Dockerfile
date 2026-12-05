# syntax=docker/dockerfile:1.7

ARG GO_VERSION=1.23.4

# --- build -------------------------------------------------------------------
FROM golang:${GO_VERSION}-bookworm@sha256:2e838582004fab0931693a3a84743ceccfbfeeafa8187e87291a1afea457ff7a AS build

ARG TINI_VERSION=v0.19.0
ARG TINI_SHA256=c5b0666b4cb676901f90dfcb37106783c5fe2077b04590973b885950611b30ee

WORKDIR /src

RUN set -eux; \
    curl -fsSLo /usr/local/bin/tini \
      "https://github.com/krallin/tini/releases/download/${TINI_VERSION}/tini-static-amd64"; \
    echo "${TINI_SHA256}  /usr/local/bin/tini" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/tini

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

# --- runtime -----------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot@sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f20d360922a80dd21f02

COPY --from=build /usr/local/bin/tini /tini
COPY --from=build /out/api /app/api

USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/tini", "--", "/app/api"]
