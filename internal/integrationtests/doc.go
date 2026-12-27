// Package integrationtests provides helpers used only from tests built with -tags=integration.
//
// Standard unit tests (`go test ./...` or `make test`) do **not** compile these files; you must pass
// `-tags=integration` (as in `make integration-test`) or integration coverage will silently be zero.
//
// Start dependencies: docker compose -f docker-compose.integration.yml up -d
// (Jaeger OTLP 4317, LocalStack 4566, OpenLDAP 389, Postgres 5433, Vault 8200, Redis 6379, Pebble 14000.)
//
// Optional: copy .env.integration.example to `.env` in the repo root so the integration-test
// scripts load credentials before `go test -tags=integration`.
//
// Run: make integration-test (loads .env, sets CERT_HERDER_INTEGRATION=1), or:
//
//	CERT_HERDER_INTEGRATION=1 go test -tags=integration -count=1 -timeout=35m ./...
//
// Windows (narrow to one test): powershell -File scripts/integration-test.ps1 -Run TestName -TestVerbose ./internal/integrationtests/
// (Use -TestVerbose, not -Verbose, which conflicts with PowerShell common parameters.)
//
// End-to-end ACME (Lego + Postgres + real Route53): see acme_vault_e2e_integration_test.go (Vault KV),
// acme_aws_e2e_integration_test.go (AWS Secrets Manager + ACM via LocalStack).
//   - LE staging single name: CERT_HERDER_INTEGRATION_LE_DOMAIN + R53 zone id.
//   - Google Trust **test** directory: CERT_HERDER_INTEGRATION_GOOGLE_TEST_DOMAIN (+ optional wildcard /
//     multi-SAN env vars documented in .env.integration.example).
//   - LE staging wildcard / multi-SAN: CERT_HERDER_INTEGRATION_LE_WILDCARD or _LE_MULTI_SAN.
//
// Unset CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK for all of the above. Assertions cover SAN coverage,
// hostname checks (including e2e.* under a wildcard), staging/Google issuer heuristics, DB + storage (Vault
// entry, Secrets Manager JSON+PFX, or ACM import).
//
// Vault delivery and login: see vault_integration_test.go. VAULT_ADDR and VAULT_TOKEN (root) select another
// server, which can be OpenBao. CERT_HERDER_INTEGRATION_SEALED_VAULT_ADDR enables the test against a sealed one.
// Delivery through the whole service: see delivery_integration_test.go. CERT_HERDER_INTEGRATION_EMPTY_VAULT_ADDR
// enables the test that seals a server; it must be one that was never initialised.
//
// ACME against Pebble, with a fake Route 53 (needs only the pebble and challtestsrv services):
// go test -tags=integration -run Pebble. See acme_pebble_integration_test.go.
//
// Live check of ACME with real Route 53, without the compose stack or a database: see
// acme_live_integration_test.go, which runs only if CERT_HERDER_LIVE_ACME_NAMES and
// CERT_HERDER_LIVE_ACME_ZONES are set.
//
// Lower-level ACME check (golang.org/x/crypto/acme only, no cert-herder issuer): see
// internal/provider/acme/le_staging_integration_test.go.
package integrationtests
