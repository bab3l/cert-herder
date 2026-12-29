# Changelog

## 0.3.0 (not released yet)

For programs that use the HTTP API, such as the Go library and the Terraform provider. Clients of 0.1.0 and
0.2.0 keep working; the one difference is that an import answers `names: []` in place of `null` for a certificate
without names.

- `GET /api/v1/version` returns the version of the server and of the API
- Lists can be read in pages with `limit` and `cursor`, and filtered by exact `name`, zones by `domain` and
  certificates also by `consumer_id`
- `Idempotency-Key` makes it safe to repeat a `POST` that creates something, for 24 hours
- `POST /api/v1/credentials` and `/tenants/{id}/credentials` accept a `secret`, and then do not return the key
- `GET /api/v1/credentials/{id}` returns one API key without its secret part, and CAs have their `issuer_id`
- `api/openapi.yaml` is complete, better suited to code generators, and checked against real answers. Several
  operation IDs changed
- Every error is JSON now, also after a crash in a request
- The image has the licences of everything in it, in `/licenses`

Upgrading migrates the database (011), which adds one table.

## 0.2.0 (2026-12-28)

- **Built-in CA** (issuer type `builtin`): made here for home use, signed by an offline root, or imported; with
  name limits, rotation, revocation and CRLs. See [docs/internal-ca.md](docs/internal-ca.md)
- **Vault PKI** (issuer type `vault_pki`) for HashiCorp Vault and OpenBao. See [docs/vault.md](docs/vault.md)
- **Client certificates** for monitoring checks in Icinga, Datadog and New Relic, with a script that collects renewed
  ones. See [docs/monitoring-checks.md](docs/monitoring-checks.md)
- Downloads as PFX, and as one PEM file with the key
- A warning, metrics and an alert for certificates that were renewed but not collected
- Signing of certificate requests (CSRs) made elsewhere, and trust bundles
- Web pages for all of this: setting up and replacing CAs, exporting the root's key, revoking, and signing CSRs
- The API shows when and why a version was revoked, and answers 502 or 503 when a CA fails or cannot be reached
- Metrics and alerts for CAs that expire and CRLs that are not renewed
- A revocation that the CA has not confirmed is shown, tried again until it is, and has a metric and an alert
- An issuer from Vault PKI cannot be deleted while certificates from it are valid, unless forced
- Imports no longer replace a certificate that was revoked
- Profiles must ask for a lifetime of at least one hour. Older ones with less keep working until they are changed
- Fix: an IP address with a zone, such as `fe80::1%eth0`, was accepted as a name
- Fix: Vault could lock a role out if wrong secrets for it were tried while a login with the right one was answered
  slowly

Upgrading migrates the database (009 and 010). Make a backup first: going back is refused once there are CAs.

## 0.1.0 (2026-12-28)

First release. It issues, imports, renews and delivers TLS certificates for one organisation.

- **Issuing** from Let's Encrypt and other ACME CAs with DNS-01 (Route 53) or HTTP-01, with wildcards, several
  zones, external account binding, and renewal when the CA advises
- **Import** of PEM and PFX files, singly or from a whole directory with `cert-herder-cli`, with a dry run. Keys
  that were exposed are marked until they are replaced
- **Delivery** to HashiCorp Vault or OpenBao (KV version 2, token or AppRole), with retries, checks for changes
  made by others, and download through the API
- **Web interface** for certificates, import, issuers, destinations, DNS zones, profiles and API keys
- **HTTP API** with keys for administrators, operators, viewers and consumers; separate tenants
- **Private keys encrypted** in the database, with a master key that can be replaced
- **Traces, metrics and logs** through OpenTelemetry, and `/metrics` for Prometheus
- SQLite for one instance, PostgreSQL for several

Not included yet: an internal CA, Vault PKI, client certificates for monitoring, Terraform, single sign-on, and
destinations other than Vault. See [ROADMAP.md](ROADMAP.md).

### If you used a version before 0.1.0

- `OTEL_EXPORTER_OTLP_ENDPOINT` must be a URL, and HTTP is the default protocol: see
  [docs/telemetry.md](docs/telemetry.md)
- Tenants other than the default one can no longer create or change DNS zones. Zones they already have stay
  active: check them
- The ports of the Docker Compose examples can be reached only from the same machine
