// Package integrationtests provides helpers used only from tests built with -tags=integration.
//
// Start dependencies: docker compose -f docker-compose.integration.yml up -d
// (Jaeger OTLP 4317, LocalStack 4566, OpenLDAP 389, Postgres 5433, Vault 8200, Redis 6379.)
//
// Optional: copy .env.integration.example to .env in the repo root so the integration-test
// scripts load credentials before go test -tags=integration.
//
// Run: make integration-test (sets CERT_HERDER_INTEGRATION=1), or:
//
//	CERT_HERDER_INTEGRATION=1 go test -tags=integration -count=1 -timeout=15m ./...
package integrationtests
