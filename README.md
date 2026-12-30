# cert-herder

Issues and renews TLS certificates and delivers them to HashiCorp Vault or OpenBao. Early development: see
[ROADMAP.md](ROADMAP.md) for what works. Names are validated with DNS-01 through
Route 53, or with HTTP-01.

## Run it locally

    docker compose up -d --build

Then open <http://127.0.0.1:8080>. This demo has no login and stores keys unencrypted.

## Run it properly

The service refuses to start without a master key and a login method.

    docker build -t cert-herder .    # or use the image of a release: ghcr.io/bab3l/cert-herder:0.3.0
    docker run --rm cert-herder generate-master-key > master.key
    printf 'admin:' > users.txt
    docker run --rm -i cert-herder hash-password >> users.txt   # type a password, then Enter
    chmod 644 master.key users.txt                              # must be readable by the container user

    docker run -d -p 127.0.0.1:8080:8080 \
      -v cert-herder-data:/data \
      -v "$PWD/master.key:/run/secrets/master.key:ro" \
      -v "$PWD/users.txt:/run/secrets/users.txt:ro" \
      -e CERT_HERDER_MASTER_KEY_FILE=/run/secrets/master.key \
      -e CERT_HERDER_AUTH_MODE=basic \
      -e CERT_HERDER_BASIC_USERS_FILE=/run/secrets/users.txt \
      cert-herder

**Back up the master key separately from the database.** Without it, no stored private key can be
recovered. With both, anyone can read them all.

Put a TLS reverse proxy in front and set `CERT_HERDER_PUBLIC_URL` to the `https://` address, so
that session cookies are sent only over TLS. Name the proxy in `CERT_HERDER_TRUSTED_PROXIES`, so that the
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
| `CERT_HERDER_LDAP_TLS` | `starttls` | `starttls` or `ldaps` |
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
| `CERT_HERDER_RENEWAL_STALE_AFTER` | `30m` | When abandoned work may be retried; at least `10m` |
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

## Development

    make setup-dev   # Python environment and Git hooks
    make test        # unit tests with the race detector

Licensed under the [Mozilla Public License 2.0](LICENSE).
