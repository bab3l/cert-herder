# Changelog

## 0.4.2 (2026-12-31)

Added:
- `CERT_HERDER_LDAP_ALLOW_UNENCRYPTED=true` permits `CERT_HERDER_LDAP_TLS=none` without development mode, for LDAP servers
  that have no TLS. [Passwords are then readable on the network](docs/deployment.md#ldap-without-tls)

## 0.4.1 (2026-12-30)

For a first production deployment. No new settings, and the database stays as it is.

Added:
- A [deployment guide](docs/deployment.md) with a Docker Compose example, from an empty server to a practised restore
- An issue form, and a table of what works with what in the README

Fixed:
- An order that a crash interrupted is repeated after about 2 minutes, not 30. After repeated interruptions the wait
  grows to an hour. An order that a controlled stop interrupted does not count as failed
- A replica that has lost a certificate's lock no longer stores or delivers its result
- "Needs attention" and filtered lists show the most urgent certificates first. New filters: Revoked, Ended
- Reloading the page of a new API key no longer makes a second key
- A form sent after the session ended says that nothing was saved, and leads back to that form
- The history of a certificate follows its progress, and failed searches and updates are shown
- Destinations no longer show a green "No login problem" when Vault cannot be reached

Changed:
- `.env.example` no longer turns on development mode or turns off the login
- A replica without its database for 50 seconds gives up its running orders
- `CERT_HERDER_RENEWAL_STALE_AFTER` is not needed any more
- The foot of each page shows the server's version

## 0.4.0 (2026-12-30)

**Before you upgrade: make a backup.** Going back to 0.3 means restoring it, because earlier versions refuse API keys
that the new version has used or made.

Security:
- Wrong API keys and failed logins can no longer fill the disk or hide other entries of the audit log: they are counted,
  and stored in summaries. New metric `cert_herder_auth_refusals_total`
- Operators can no longer use `custom_acme_url` to explore the server's network or to read answers from it. Only
  administrators see why a connection failed
- A web session ends when its user is removed or changed, in the users file or in LDAP
- A flood of wrong passwords or API keys no longer uses up the CPU: few are checked at a time, and the others are
  answered 503 (`busy` in the API) with `Retry-After`. Refused logins take at least a second
- API keys that only begin like an old one of 72 characters are refused
- Orders of an ACME server that ask for other names, or for more authorizations than names, are refused
- The image is based on distroless static, without a C library. Images are scanned before they are published, and
  releases have attestations of their build and contents: see `docs/verifying-releases.md`

Changed:
- Certificates that name a CA on a **private address** in `custom_acme_url` are not renewed until an administrator adds
  an issuer with the same `directory_url`, or sets `CERT_HERDER_CUSTOM_ACME_NETWORKS`. The error says so
- Link-local, multicast and cloud metadata addresses are refused everywhere
- API keys are stored as SHA-256 hashes, which makes requests much faster. Existing keys keep working
- Everybody must sign in to the web interface once more. Mount the directory of a users file, not the file itself, so
  that changes are seen
- Request headers are limited to 64 KiB
- `CERT_HERDER_SESSION_REDIS_ADDR` is checked at the start: host, port and database number must be valid
- The Go module is now `github.com/bab3l/cert-herder`

Added:
- `CERT_HERDER_CUSTOM_ACME_NETWORKS` and `CERT_HERDER_PRIVATE_NETWORKS`
- `CERT_HERDER_LDAP_ADMIN_GROUP`
- Redis with a password and TLS (`rediss://`), `CERT_HERDER_SESSION_REDIS_ADDR_FILE` and
  `CERT_HERDER_SESSION_REDIS_CA_FILE`

## 0.3.0 (2026-12-29)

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
