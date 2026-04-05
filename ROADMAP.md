# cert-herder — planning and roadmap

Centralized TLS certificate lifecycle service: ACME (Let’s Encrypt and other CAs), manual upload and CSR workflows, DNS-01 / HTTP-01 challenges, and distribution to secrets stores (AWS, Vault, Azure). This document tracks intent and sequencing; it is not a commitment calendar.

**Source:** [github.com/bab3l/cert-herder](https://github.com/bab3l/cert-herder) (private until ~1.0). Remote: `https://github.com/bab3l/cert-herder.git`. The Go `module` path in `go.mod` is still `github.com/cert-herder/cert-herder`; aligning it with this org/repo is a separate rename when you want `go install github.com/bab3l/cert-herder/...` to match reality.

## Current state (snapshot)

- **Core**: Domain models, port interfaces, SQLite/PostgreSQL store (`database/sql` + dialect rebind), migrations (goose), Chi JSON API, HTMX UI, basic/LDAP auth, audit logging, OpenTelemetry export.
- **ACME**: Catalog of directory URLs; issuance and renewal via [go-acme/lego](https://github.com/go-acme/lego) with DNS-01 / HTTP-01 adapters to existing solvers; encrypted ACME account keys in DB (`acme_accounts`); per-request renewal policy (`renewal_enabled`, `sunset_at`, optional `renewal_lead_seconds`); issuance history (`cert_request_issuances`); background renewal scheduler; JSON API (`POST /issue`, `POST /renew`, `PATCH` updates).
- **DNS**: Route 53 and Azure DNS solvers (interfaces in place for DNS-01).
- **HTTP-01**: Central token store and challenge route.
- **Sinks**: AWS Secrets Manager, ACM import, Vault KV v2, Azure Key Vault; PFX packaging where applicable.
- **Quality**: Unit tests with `-race`, Docker-backed integration tests (`//go:build integration`), pre-commit/pre-push hooks (format, lint, gosec, tests).

## Principles

1. **Explicit operator control**: Secrets and CA choices stay in config and env, not magic defaults in code.
2. **Small, swappable ports**: Cloud and vendor code stays behind interfaces for testing and optional builds later if needed.
3. **Observable by default**: Structured logs, traces to OTLP, audit trail for security-relevant actions.

## Roadmap

### Phase 1 — Reliability and contributor experience (near term)

- [x] **Local dev environment**: Python `.venv` with `pre-commit` (`make setup-dev`), commit + push hooks; `.venv/` gitignored.
- [x] **CI pipeline** (GitHub Actions): `.github/workflows/ci.yml` runs pre-commit (lint, format, gosec, detect-secrets) and pre-push tests with `-race`; `.github/workflows/govulncheck.yml` runs weekly; `.github/workflows/container.yml` builds multi-arch images to GHCR; Dependabot in `.github/dependabot.yml`.
- [ ] **Release hygiene**: Versioned changelog, tagged releases, container image build recipe if operators want it.
- [ ] **Configuration reference**: Single doc listing env vars and safe defaults (no new prose in code beyond what exists).
- [ ] Harden integration tests: stable waits, clearer failure messages, optional narrower compose profile for fast subsets.

### Phase 2 — Real ACME issuance

- [ ] Integrate a maintained ACME client (account registration, EAB where required, order flow, challenge orchestration).
- [ ] Persist ACME account keys and certificate metadata; align with renewal and revocation stories.
- [ ] End-to-end tests against **staging** CAs (e.g. Let’s Encrypt staging) where feasible in CI or documented manual runs.

### Phase 3 — Renewal and operations

- [ ] Background renewal scheduler with configurable lead time (config already exposes renewal lead helper—wire to a worker).
- [ ] Metrics: cert expiry, issuance/renewal success and latency, sink write outcomes.
- [ ] Optional notifications (webhook or email) on failure—behind interfaces.

### Phase 4 — Security and multi-tenant posture

- [ ] Tighten LDAP/basic auth edge cases; session or API token option if browser UX demands it (today: basic/LDAP only by design).
- [ ] File path and sink ACL review (`os.Root` or documented constraints for operator-supplied paths).
- [ ] Rate limiting and size limits on API bodies where not already enforced.

### Phase 5 — Platform breadth (as demand appears)

- [ ] Additional DNS providers or sinks driven by the same port interfaces.
- [ ] Read-only API surfaces for external automation (Terraform provider, etc.)—handlers already framed as integration-oriented.
- [ ] HA deployment notes: PostgreSQL, shared HTTP-01 token store, secret backend locking if multiple replicas issue simultaneously.

## Local tooling (quick reference)

- **Git**: Hooks require a repository (`git init` if you are starting from a plain folder).
- **Python venv + hooks**: `make setup-dev` (or `scripts/setup-dev.ps1` / `scripts/setup-dev.sh`). Activate `.venv`, then optional: `.venv/Scripts/pre-commit run --all-files` (Windows) or `.venv/bin/pre-commit run --all-files` (Unix).
- **Go CLIs on `PATH`**: `golangci-lint`, `gosec`, `goimports` — see `.pre-commit-config.yaml` for install hints.

## How this document is maintained

Update phases when scope shifts. Prefer checking off items in git history rather than rewriting completed work here; keep the next 1–2 phases concrete and the later phases directional.

## License

The cert-herder source tree is licensed under the **Mozilla Public License 2.0** (MPL-2.0). See [`LICENSE.MPL2`](LICENSE.MPL2). The HTTP API description in [`api/openapi.yaml`](api/openapi.yaml) uses the same license in `info.license`.
