# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/cert-herder ./cmd/cert-herder

FROM gcr.io/distroless/base-debian12:nonroot
WORKDIR /data

COPY --from=build /out/cert-herder /usr/local/bin/cert-herder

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
