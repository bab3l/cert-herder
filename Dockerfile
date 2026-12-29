# syntax=docker/dockerfile:1

# Runs on the build machine and cross-compiles; emulating another CPU here is many times slower.
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
# No defaults here: they would override the platform being built.
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/cert-herder/cert-herder/internal/version.Version=${VERSION}" \
    -o /out/ ./cmd/cert-herder ./cmd/cert-herder-cli

# The licences of what is in the programs. A dependency with another kind of licence stops the build.
ARG GO_LICENSES=github.com/google/go-licenses/v2@v2.0.1
RUN go run ${GO_LICENSES} check ./cmd/... --ignore github.com/cert-herder/cert-herder \
        --allowed_licenses=MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0 && \
    go run ${GO_LICENSES} save ./cmd/... --ignore github.com/cert-herder/cert-herder --save_path=/licenses && \
    cp LICENSE /licenses/ && cp internal/web/static/htmx-LICENSE.txt /licenses/ && \
    mkdir /licenses/go && cp "$(go env GOROOT)/LICENSE" /licenses/go/

FROM gcr.io/distroless/base-debian12:nonroot
WORKDIR /data

COPY --from=build /out/cert-herder /out/cert-herder-cli /usr/local/bin/
COPY --from=build /licenses /licenses

EXPOSE 8080

# The operator must also set CERT_HERDER_MASTER_KEY(_FILE) and CERT_HERDER_AUTH_MODE;
# the service does not start without them.
ENV CERT_HERDER_LISTEN=:8080 \
    CERT_HERDER_PUBLIC_URL=http://127.0.0.1:8080 \
    CERT_HERDER_DB_DRIVER=sqlite \
    CERT_HERDER_DATABASE_URL=file:/data/cert-herder.db?cache=shared&mode=rwc \
    OTEL_SERVICE_NAME=cert-herder

USER nonroot:nonroot
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/cert-herder"]
