# cert-herder design

Status: proposed, December 2026. This describes the target; [ROADMAP.md](../ROADMAP.md) tracks
what is built.

## Purpose

cert-herder issues, imports, stores, renews and delivers TLS certificates for one organisation.
Requirements, in priority order:

1. Public certificates from ACME CAs, renewed and delivered automatically.
2. Replacement of a legacy process that keeps certificates in a Git repository.
3. Client certificates for monitoring checks (Icinga, Datadog, New Relic) that call websites and
   APIs over mutual TLS, with or without Vault.
4. Management from several places: HTTP API, Terraform, command line and web interface.

It must suit both a home setup (one container, SQLite) and a workplace (PostgreSQL, several
replicas, single sign-on).

## Decisions

| Decision | Choice | Reason |
|---|---|---|
| Internal CA | Built-in CA and Vault PKI, behind one issuer interface | The built-in CA removes the need for Vault; Vault PKI suits sites that already run it |
| Private keys | cert-herder keeps an encrypted copy | Needed to redeliver, and to serve agents without another secret store |
| Cryptography | Go's standard library and established libraries only | No home-made ciphers, key derivation, signatures or padding, even for old file formats |
| Client certificates | Internal CAs only | Let's Encrypt has stopped issuing client-auth certificates and other public CAs are following |
| Tenants | Isolated in the data model from the start | Adding it later means migrating every table |
| Work execution | Database-backed job queue | Issuing can outlast an HTTP request and must survive restarts |

## Data model

Every row except `tenant` has a `tenant_id`.

| Object | Purpose |
|---|---|
| Tenant | Isolation boundary. A `default` tenant always exists |
| Consumer | An application, agent, host or team. Owns certificates and credentials; limited by policy |
| Credential | Authenticates a consumer or administrator. Scoped, expiring, revocable |
| Issuer | A configured CA: `acme`, `builtin` or `vault_pki` |
| Profile | Usage (server, client, both), key type, lifetime, renewal rule, permitted names |
| Certificate | The managed item: names, profile, issuer, owner |
| Certificate version | One issued or imported certificate with its encrypted key. Never edited |
| Destination | Where to deliver: Vault KV, AWS, Azure, or the built-in store only |
| Delivery | State of one version at one destination: pending, delivered, failed, drifted, superseded |
| DNS zone | A zone and the credentials used for DNS-01 |
| Job | A unit of work with lock, attempt count and next attempt time |

Certificate requests and issuances from older versions became certificates and certificate
versions of the `default` tenant.

### Tenant isolation

- Repository methods take a tenant from the authenticated caller, never from request data.
- Foreign keys include `tenant_id`, so the database rejects cross-tenant references.
- Each tenant has its own data encryption key.
- Issuers, including built-in CAs, belong to one tenant. Sharing one is an explicit grant.
- A test runs every endpoint as tenant B against tenant A's objects and expects "not found".
- With a single tenant, the interfaces do not mention tenants.

## Issuers

One interface: take a CSR and a profile, return a certificate and chain. cert-herder always
creates or receives the CSR, so key handling is the same for every issuer.

### Built-in CA

- **Hierarchy.** A root signs an issuing CA, which signs leaves. The recommended setup imports an
  issuing CA signed by a root kept offline. For home use, cert-herder can generate both; the root
  key can then be exported and removed.
- **Constraints.** Issuing CAs have path length zero. Name constraints are supported where
  relying software honours them. Issuers can be limited to client certificates only.
- **CA keys.** Encrypted at rest and used only through Go's `crypto.Signer` interface, so a cloud
  KMS or HSM can be added without changing issuance. Never returned by the API.
- **Serial numbers** are random and unique per issuer.
- **Revocation.** A signed CRL per issuer at a public URL. OCSP only if a relying party needs it.
- **Rotation.** The new issuing CA is published in the trust bundle before it is used. The old one
  stays there until its last certificate expires.

### Vault PKI

cert-herder signs CSRs through a Vault role and never holds the CA key. It logs in with AppRole
or Kubernetes auth and renews its own token. Both cert-herder's profile and the Vault role must
permit a request.

### ACME

- DNS-01 through configured zones; HTTP-01 with tokens stored in the database so any replica can
  answer.
- Renewal timing comes from the CA (ARI) when offered, otherwise at two thirds of the lifetime.
  Let's Encrypt is moving to 45-day certificates, so fixed 30-day or 60-day rules do not work.

## Keys

**Encryption at rest.** Each private key is encrypted with its tenant's data key. Data keys are
encrypted with a master key from one of: a key file or environment variable, Vault Transit, or a
cloud KMS. The first is the default and works at home. The service refuses to start without a
master key unless a development flag is set. The master key must be backed up separately from
the database: a database backup alone cannot be decrypted, and losing the master key loses every
stored private key.

**Key rotation.** Renewal creates a new key by default. A profile can keep the existing key for
systems that pin it.

**Bring your own key.** A consumer may send a CSR instead. cert-herder then stores no key for that
certificate, cannot redeliver the key, and needs a new or repeated CSR to renew.

## Monitoring checks using mutual TLS

The checks run in Icinga, Datadog and New Relic. cert-herder generates their client certificates;
it does not integrate with those products yet.

**Built first**

1. An administrator registers a consumer per platform or check, and allows it a client-only
   profile with a permitted name pattern, for example `icinga-*.checks.internal`.
2. cert-herder creates the key and certificate from the built-in CA or Vault PKI.
3. The certificate, key and chain are downloaded as PEM or PFX through the web interface or the
   API, or delivered to a destination such as Vault. Every key download is audited.
4. The site or API under test trusts the CA bundle from `GET /v1/issuers/{id}/trust-bundle`.

Until delivery is automated, someone installs each renewed certificate by hand. Profiles for these
checks should therefore use a longer lifetime than an automated one would, for example 90 days,
and renew early so old and new certificates overlap. The interface shows certificates that were
renewed but not downloaded since, because a check still using the old one will fail at expiry.

Accepting a certificate proves only that the CA issued it, so sites should also check the client's
name. Use one certificate per platform or check, not a shared one, so that one can be revoked
alone.

**Possible later**

- Icinga: a command-line client on the Icinga host that fetches or renews files and reloads.
- Datadog and New Relic: destinations that update the credential through the vendor's API. What
  each vendor supports needs checking when this is built.
- Agents that authenticate with a workload identity token or their current certificate, create
  their own key and send only a CSR.

## Import and the Git repository

Import accepts PEM and PFX, singly through the API or in bulk with the command-line client:

    cert-herder-cli import --dir ./legacy-certs --dry-run

The dry run reports each certificate found, its matching key, expiry, chain problems and
duplicates, and changes nothing.

| Imported | Managed as |
|---|---|
| Certificate and key | Stored and delivered; renewed once an issuer is assigned |
| Certificate only | Expiry monitoring until it is reissued |

**Keys that have been in Git should be treated as exposed.** Everyone who has cloned the
repository has them, and deleting the files leaves them in history. Bulk import therefore marks
keys as exposed by default. They keep working, so nothing breaks on the day, but the interface
lists them, they are always replaced with a new key at renewal, and an early reissue can be
scheduled. Revoke the old certificate once its replacement is in use.

Migration order: import, assign issuers, deliver alongside the old process, move consumers over,
reissue with new keys, revoke, then archive the repository.

## Delivery

Each version is delivered to each destination by its own job, with retries and recorded state. A
certificate is shown as healthy only when its current version is delivered everywhere. Paths are
templates, such as `certs/{consumer}/{name}`. ACM imports reuse the existing ARN, so load balancers
pick up renewals. The built-in store is always available: authorised consumers can fetch their
current certificate through the API, and every read of a private key is audited.

## Interfaces

- **HTTP API.** Versioned and described by OpenAPI, with paging, idempotency keys, structured
  errors and size limits. Other interfaces use only this API. Tests check real answers of every
  operation against the document, and compare its values, limits and request fields with the code.
  - *Paging* is by the last object's sort key, not by an offset, so changes in between do not make
    pages repeat or skip objects.
  - *Idempotency keys* belong to one API key. The ID of the new object, and the secret of a new API
    key, are chosen and stored before the object is made. So a request that was interrupted
    finds its object again, and the database refuses a second one. An attempt holds the request for
    two minutes. Taking longer does no harm, because of the ID. Only signing a CSR is not safe to do
    twice, so it also has the certificate's lock, which outlasts a crash by half an hour. The next
    attempt writes the audit entry if the one before did not get to it. The request's digest and the answer are
    encrypted with the tenant's data key, because both can reveal secrets, and are deleted after a day.
    Dry runs are not kept, and one API key can have 32 MiB at most.
- **Go client.** `go-cert-herder`, generated from the OpenAPI document.
- **Terraform provider.** `terraform-provider-certherder`: consumers, credentials, issuers,
  profiles, zones, destinations and certificates. Private keys never enter state. A certificate
  exposes its delivery path, and an ephemeral resource (Terraform 1.10 or later) can read a key
  when nothing else will do.
- **Command-line client.** Bulk import first; fetching and renewing files on a host later.
- **Web interface.** Expiry overview, certificates and history, consumers, issuers, destinations,
  import, failures and audit log. Server-rendered with templ and HTMX, as now.

## Access control

- Login is required by default. `disabled` works only with a development flag.
- People: OIDC, LDAP over TLS, or local users. Roles: viewer, operator, administrator.
- Consumers: only their own certificates, within the names, profiles and issuers granted.
- CA creation, issuer grants and private key reads are separate permissions.

## OpenTelemetry

- **Traces.** Every job has a root span linked to the request that created it. Child spans cover
  ACME, DNS, CA signing, delivery and database calls.
- **Metrics.** Time to expiry, issuance and renewal results and duration, delivery results, queue
  depth and age, CA expiry, CA signing count. Also available in Prometheus format.
- **Logs.** Structured, with trace and span IDs, exported over OTLP as well as standard output.
- Standard `OTEL_*` variables are honoured, including TLS and resource attributes.
- Private keys, tokens, CSR bodies and EAB secrets are never recorded. Tests check this.

## Several replicas

PostgreSQL is required. Jobs are claimed with a lock that expires, so a crashed replica's work is
picked up by another. HTTP-01 tokens and sessions are shared.

## Not planned

Public CA operation, code signing or S/MIME certificates, and SSH certificates.
