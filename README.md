# cert-herder

Issues and renews TLS certificates and delivers them to HashiCorp Vault or OpenBao. Names are validated with DNS-01
through Route 53, or with HTTP-01.

**Status:** public since 2026-12-30 and before 1.0. Try it beside what you have now before you depend on it; see
[support and compatibility](#support-and-compatibility) and [ROADMAP.md](ROADMAP.md).

## Run it locally

    docker compose up -d --build

Then open <http://127.0.0.1:8080>. This demo has no login and stores keys unencrypted.

## Run it properly

**For a server, follow [docs/deployment.md](docs/deployment.md):** Docker Compose with a TLS proxy, PostgreSQL,
secrets as files, backups, restore, upgrade and hardening.

The service refuses to start without a master key and a login method. To try that with one container and SQLite:

    image=ghcr.io/bab3l/cert-herder:0.4.1
    docker run --rm $image generate-master-key > master.key
    read -rsp 'Password: ' password; echo                          # 12 characters or more
    { printf 'admin:'; printf '%s\n' "$password" | docker run --rm -i $image hash-password; } > users.txt
    sudo chown 65532:65532 master.key users.txt                    # the user of the container
    sudo chmod 400 master.key users.txt

    docker run -d --name cert-herder --restart unless-stopped --stop-timeout 60 -p 127.0.0.1:8080:8080 \
      -v cert-herder-data:/data \
      -v "$PWD/master.key:/run/secrets/master.key:ro" \
      -v "$PWD/users.txt:/run/secrets/users.txt:ro" \
      -e CERT_HERDER_MASTER_KEY_FILE=/run/secrets/master.key \
      -e CERT_HERDER_AUTH_MODE=basic \
      -e CERT_HERDER_BASIC_USERS_FILE=/run/secrets/users.txt \
      $image

**Back up the master key separately from the database.** Without it, no stored private key can be
recovered. With both, anyone can read them all.

Put a TLS reverse proxy in front and set `CERT_HERDER_PUBLIC_URL` to the `https://` address, so
that session cookies are sent only over TLS. Set it before you make a [built-in CA](docs/internal-ca.md#revocation):
without it, certificates have no address of a revocation list. `/metrics` needs no login: keep it off the public
address with `CERT_HERDER_METRICS_LISTEN`. Name the proxy in `CERT_HERDER_TRUSTED_PROXIES`, so that the
limit on failed logins counts for each client. See [docs/web.md](docs/web.md) for this and for the web interface.

**Back up the database and stop every replica before upgrading.** Older versions cannot use the new
tables, and the upgrade cannot be undone. Keys and issued certificates left behind by a deleted request are kept in tables
named `orphaned_…`; the log names them at each start until you delete the rows. Keep the tables
themselves: the service does not start without them.

When stopping, the service waits up to 40 seconds for certificates being issued. Give the container
a stop timeout of a minute (`docker stop -t 60`, or `stop_grace_period: 1m` in Compose).

To check that an image is the one that was released, see [Verifying a release](docs/verifying-releases.md).

## Issuing

`POST /api/v1/certificates/{id}/issue` and `/renew` queue a job and return at once. Follow it at
`GET /api/v1/jobs/{id}`. A job that fails is retried with growing delays, up to 12 attempts, and a
job interrupted by a restart is picked up again. Posting again while a job waits for a retry runs
it immediately.

## Importing

`cert-herder-cli` imports a directory of PEM and PFX files, such as the Git repository that
cert-herder is to replace. See [docs/import.md](docs/import.md). It is in the container image, at
`/usr/local/bin/cert-herder-cli`.

For a certificate that you request from a CA yourself, create it with `provider_kind` `manual`, get
a CSR from `POST /api/v1/certificates/{id}/csr`, and upload the result to
`POST /api/v1/certificates/{id}/versions`. The key made with the CSR is added to it.

## Delivery and download

Create a destination with `POST /api/v1/destinations` and name it in a certificate's
`destination_ids`. Every version is then delivered there, and entries that are missing or were changed
are repaired. [docs/vault.md](docs/vault.md) describes the setup and what happens after errors.

A certificate can also be downloaded, for example with a `consumer` key:

1. `GET /api/v1/certificates/{id}/versions/current` returns the certificate, its chain and the
   version's `id`.
2. `GET /api/v1/certificates/{id}/versions/{version_id}/private-key`, with that `id`, returns the key
   that belongs to it, even if the certificate was renewed in between.

## Access

Each API key has a role:

| Role | May |
|---|---|
| `admin` | do everything, including reading private keys |
| `operator` | manage certificates, and read the configuration |
| `viewer` | read everything except private keys and API keys |
| `consumer` | read the certificates of one consumer, with their private keys |

Create keys in the web interface, or a consumer's key with `POST /api/v1/credentials`. Everyone who
can log in to the web interface is an administrator: [who that is](docs/web.md#who-can-sign-in). Every private key download is audited.

## Issuers, profiles and DNS zones

A certificate either names an ACME CA itself or has an `issuer_id`. A configured issuer has its own
directory, contact and external account, and does not use the `CERT_HERDER_ACME_*` settings for them. A CA in a
private network needs an issuer, or [a setting](docs/operations.md#outgoing-connections).

A profile sets the type of new private keys, whether a renewal keeps the key, and when to renew. The
lifetime is up to the CA. Unless a certificate or profile says how long before expiry to renew, the
CA's suggestion (ACME Renewal Information) decides, or else 30 days or a third of the lifetime,
whichever is shorter.

The dns-01 challenge needs a DNS zone in Route 53: see [docs/route53.md](docs/route53.md).

cert-herder can be a CA itself, for internal names and client certificates: see [docs/internal-ca.md](docs/internal-ca.md).
It can also have them signed by the PKI secrets engine of HashiCorp Vault or OpenBao: see [docs/vault.md](docs/vault.md).

Client certificates for Icinga, Datadog and New Relic checks: see [docs/monitoring-checks.md](docs/monitoring-checks.md).

Consumers restrict who gets which names.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `CERT_HERDER_MASTER_KEY` or `_FILE` | required | Encrypts private keys in the database |
| `CERT_HERDER_OTHER_MASTER_KEYS` or `_FILE` | | Master keys that are accepted too, only while [replacing the key](docs/operations.md#replace-the-master-key) |
| `CERT_HERDER_AUTH_MODE` | required | `basic` or `ldap` |
| `CERT_HERDER_BASIC_USERS_FILE` | | Lines of `username:hash`, for `basic` |
| `CERT_HERDER_LDAP_HOST`, `_PORT` | port 389 or 636 | LDAP server |
| `CERT_HERDER_LDAP_TLS` | `starttls` | `starttls`, `ldaps`, or `none` with the next setting |
| `CERT_HERDER_LDAP_ALLOW_UNENCRYPTED` | `false` | Permits `none`: [passwords cross the network readable](docs/deployment.md#ldap-without-tls) |
| `CERT_HERDER_LDAP_CA_FILE` | system roots | CA bundle for the LDAP server |
| `CERT_HERDER_LDAP_BIND_DN`, `_BIND_PASSWORD`, `_BASE_DN` | | Search account and search base |
| `CERT_HERDER_LDAP_USER_FILTER` | `(uid=%s)` | Finds the user by name |
| `CERT_HERDER_LDAP_ADMIN_GROUP` | everybody the filter finds | DN of the group whose members may log in, as [administrators](docs/web.md#who-can-sign-in) |
| `CERT_HERDER_DEV_MODE` | `false` | Permits no master key, no login and unencrypted LDAP |
| `CERT_HERDER_LISTEN` | `:8080` | Listen address |
| `CERT_HERDER_PUBLIC_URL` | `http://127.0.0.1:8080` | External address. Also in the certificates of the [built-in CA](docs/internal-ca.md#revocation), for CRLs |
| `CERT_HERDER_TRUSTED_PROXIES` | none | Reverse proxies that name the client in `X-Forwarded-For`: addresses or networks, separated by commas |
| `CERT_HERDER_DB_DRIVER` | `sqlite` | `sqlite` or `postgres` |
| `CERT_HERDER_DATABASE_URL` | local SQLite file | Database connection |
| `CERT_HERDER_SESSION_REDIS_ADDR` or `_FILE` | in memory | Redis for web sessions: `rediss://user:password@host:port/0` with TLS, `redis://…` or `host:port` without. See [sessions](docs/web.md#sessions) |
| `CERT_HERDER_SESSION_REDIS_CA_FILE` | system roots | CA bundle for Redis with TLS |
| `CERT_HERDER_API_BOOTSTRAP_JSON` | | API keys to create once; see `.env.example` |
| `CERT_HERDER_ACME_CONTACT_EMAIL` | | Contact given to the CA |
| `CERT_HERDER_ACME_EAB_JSON` | | External account binding per CA, for the default tenant only; see `.env.example` |
| `CERT_HERDER_ACME_USER_AGENT` | `cert-herder/` and the version | Sent to the CA |
| `CERT_HERDER_RENEWAL_POLL_INTERVAL` | `5m` | How often to look for due renewals |
| `CERT_HERDER_RENEWAL_STALE_AFTER` | `30m` | Not needed any more: interrupted orders are repeated after 2 minutes. Only locks taken by 0.4.0 or older last this long. At least `10m`, the same in all replicas; stop them all to change it |
| `CERT_HERDER_CUSTOM_ACME_NETWORKS` | none | Private networks in which a certificate may name a CA itself (`custom_acme_url`): see [outgoing connections](docs/operations.md#outgoing-connections) |
| `CERT_HERDER_PRIVATE_NETWORKS` | all | Private networks that issuers and destinations may be in, or `none` |
| `CERT_HERDER_METRICS_LISTEN` | with the rest | Separate address for `/metrics`, which needs no login |
| `OTEL_EXPORTER_OTLP_ENDPOINT` and others | off | Export of traces, metrics and logs; see [docs/telemetry.md](docs/telemetry.md) |

## HTTP API

[api/openapi.yaml](api/openapi.yaml) describes it completely; tests compare it with the real answers. Within
`/api/v1` nothing is removed or made stricter, but new fields and values can appear.

- `GET /api/v1/version` tells the server's version.
- Lists are complete unless you ask for pages with `?limit=`. The `Link` header has the next page. `?name=` finds an
  object by its exact name.
- `Idempotency-Key`, with a new random value for each object, makes it safe to repeat a `POST` that creates something.
- `POST /api/v1/credentials` accepts a `secret` of your own, for programs that must not store the answer.

## Support and compatibility

cert-herder has one maintainer. Report problems as [issues](https://github.com/bab3l/cert-herder/issues/new/choose),
and vulnerabilities [privately](SECURITY.md). Only the latest release gets fixes. Before 1.0 a new minor version can
need new settings or change behaviour, which the [changelog](CHANGELOG.md) says; within API v1 nothing is removed.

Upgrade the server first, then the clients.

| cert-herder | [Terraform provider](https://github.com/bab3l/terraform-provider-certherder) | [Go library](https://github.com/bab3l/go-cert-herder) |
|---|---|---|
| 0.4 | 0.1, which warns that it was not tested with 0.4 | 0.1 |
| 0.3 | 0.1 | 0.1 |
| 0.1, 0.2 | none | 0.1, without paging, idempotency and the version |

| Needs | Versions |
|---|---|
| Image and binaries | Linux, amd64 and arm64 |
| Database | SQLite, built in; PostgreSQL 16 and 17 are tested |
| Delivery and PKI | HashiCorp Vault or OpenBao, KV version 2 |
| Terraform | 1.11 or later |

## Development

    make setup-dev   # Python environment and Git hooks
    make test        # unit tests with the race detector

Licensed under the [Mozilla Public License 2.0](LICENSE).
