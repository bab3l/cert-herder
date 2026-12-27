# Changelog

## 0.1.0 (not released yet)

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
