# cert-herder — planning and roadmap

Centralized TLS certificate lifecycle service: ACME (Let’s Encrypt and other CAs), manual upload and CSR workflows, DNS-01 / HTTP-01 challenges, and distribution to secrets stores (AWS, Vault, Azure). This document tracks intent and sequencing; it is not a commitment calendar.

**Source:** [github.com/bab3l/cert-herder](https://github.com/bab3l/cert-herder) (private until ~1.0). Remote: `https://github.com/bab3l/cert-herder.git`. The Go `module` path in `go.mod` is still `github.com/cert-herder/cert-herder`; aligning it with this org/repo is a separate rename when you want `go install github.com/bab3l/cert-herder/...` to match reality.

## Current state

Working: SQLite/PostgreSQL store with isolated tenants, JSON API with scoped credentials, web interface,
basic/LDAP login, audit log, OpenTelemetry. Public certificates through ACME with DNS-01 (Route 53) or HTTP-01,
configured issuers and profiles, and renewal when the CA advises. Delivery to Vault KV with retries,
drift checks and download by consumers. Import of PEM and PFX files through the API and
`cert-herder-cli`, and upload of certificates made from a CSR.

Written and tested as packages, but **not connected to the running service**: the older Azure DNS, Azure
Key Vault, AWS Secrets Manager and ACM code.

See [docs/design.md](docs/design.md) for the target design.

## Principles

1. **Explicit operator control**: Secrets and CA choices stay in config and env, not magic defaults in code.
2. **Small, swappable ports**: Cloud and vendor code stays behind interfaces for testing and optional builds later if needed.
3. **Observable by default**: Structured logs, traces to OTLP, audit trail for security-relevant actions.

## Roadmap

Telemetry, tests and documentation are part of each phase, not a separate one.

### Phase 1: Foundation

- [x] Renewal safety: per-request lock, retry backoff, lifetime-aware timing, recovery after a crash
- [x] Encrypt private keys at rest, with a required master key; new key on renewal by default
- [x] Login required by default; LDAP over TLS; login rate limit
- [x] Tenants, consumers, scoped credentials, issuers, profiles, zones, destinations
- [x] Durable job queue for issuing
- [x] Traces, metrics and logs for jobs and outgoing calls
- [x] README and configuration reference

### Phase 2: Public certificates and import (first usable release)

- [x] Route 53 zones, including several zones and apex plus wildcard in one certificate
- [x] Vault KV delivery with AppRole login; built-in store with authorised download
- [x] ACME Renewal Information
- [x] Remove Buypass, which no longer issues certificates
- [x] PEM and PFX import; bulk import from a directory with dry run and exposed-key tracking
- [x] Decode uploaded PFX files in a separate process with a time limit
- [x] Limit which hosted zones and roles a tenant's DNS zones may name
- [x] Share job workers fairly, so that one tenant's slow CA or destination cannot hold up the others
- [x] End-to-end CI test with a local ACME server and Vault
- [x] Leave out paused destinations when claiming jobs, so that thousands of certificates waiting for one dead
  server cannot hold up others; tell a dead mount from a dead server
- [x] Master key replacement; login limits behind a proxy
- [x] Web pages for certificates, import, failures, issuers, destinations, zones, profiles and the audit log
- [ ] Tagged release and container image

### Phase 3: Internal CAs and client certificates

- [ ] Built-in CA: generate or import, sign, CRL, trust bundle, rotation
- [ ] Vault PKI issuer
- [ ] Client profiles for monitoring checks (Icinga, Datadog, New Relic); PEM and PFX download
- [ ] Warning when a renewed certificate has not been collected
- [ ] CSR signing endpoint

### Phase 4: Terraform

- [ ] Stable v1 API: paging, idempotency, structured errors
- [ ] `go-cert-herder` client
- [ ] Terraform provider: consumers first, then the remaining objects

### Phase 5: Full web interface and access control

- [ ] Consumers and tenants
- [ ] OIDC login and roles
- [ ] Before tenants from outside the organisation: let the operator limit which networks destinations and
      issuers may reach, and say less in network errors

### Phase 6: Breadth

- [ ] ACM (reusing ARNs), AWS Secrets Manager and Azure destinations; Azure DNS
- [ ] Discovery of existing certificates in Vault and ACM
- [ ] Import PKCS#7 (`.p7b`) files, using an established library
- [ ] KMS and Vault Transit master keys; KMS or HSM for CA keys
- [ ] Delivery to Icinga hosts, Datadog and New Relic; workload identity for agents
- [ ] Notifications; multi-replica deployment guide

## Local tooling (quick reference)

- **Git**: Hooks require a repository (`git init` if you are starting from a plain folder).
- **Python venv + hooks**: `make setup-dev` (or `scripts/setup-dev.ps1` / `scripts/setup-dev.sh`). Activate `.venv`, then optional: `.venv/Scripts/pre-commit run --all-files` (Windows) or `.venv/bin/pre-commit run --all-files` (Unix).
- **Go CLIs on `PATH`**: `golangci-lint`, `gosec`, `goimports` — see `.pre-commit-config.yaml` for install hints.

## How this document is maintained

Update phases when scope shifts. Prefer checking off items in git history rather than rewriting completed work here; keep the next 1–2 phases concrete and the later phases directional.

## License

The cert-herder source tree is licensed under the **Mozilla Public License 2.0** (MPL-2.0). See [`LICENSE.MPL2`](LICENSE.MPL2). The HTTP API description in [`api/openapi.yaml`](api/openapi.yaml) uses the same license in `info.license`.
