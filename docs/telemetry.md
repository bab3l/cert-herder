# Traces, metrics and logs

cert-herder sends traces, metrics and logs with OpenTelemetry (OTLP). Metrics are also at `/metrics` in
Prometheus format, and logs always go to standard output as JSON. Without the variables below nothing
leaves the service.

Private keys, passwords, tokens, API keys, EAB secrets and CSRs are never part of it, and a test checks this.
Certificate names, domains, tenant IDs and user names can be in traces and logs.

## Turning it on

    OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4318

For a collector that expects gRPC:

    OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4317
    OTEL_EXPORTER_OTLP_PROTOCOL=grpc

The standard variables apply:

| Variable | Default | Purpose |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | off | `https://host:port`; `http://` sends without encryption |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` | or `grpc` |
| `OTEL_EXPORTER_OTLP_HEADERS` | | `name=value,…`, for example to log in |
| `OTEL_EXPORTER_OTLP_CERTIFICATE` | system roots | File with the CA of the collector's certificate |
| `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, `_CLIENT_KEY` | | Files for mutual TLS |
| `OTEL_EXPORTER_OTLP_TIMEOUT` | `10000` | Milliseconds for one export |
| `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | `otlp` with an endpoint | `none` turns one off |
| `OTEL_SERVICE_NAME` | `cert-herder` | |
| `OTEL_RESOURCE_ATTRIBUTES` | | `name=value,…`, for example `deployment.environment.name=production` |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | `parentbased_always_on` | Which traces to record |
| `OTEL_METRIC_EXPORT_INTERVAL` | `60000` | Milliseconds |
| `OTEL_SDK_DISABLED` | `false` | `true` turns all exports off, but not `/metrics` |

Each of the `OTEL_EXPORTER_OTLP_…` variables also exists for one signal, such as
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`. Such an endpoint is used as it is; to the general one, HTTP adds
`/v1/traces` and so on. Only signals that have an endpoint are sent. The standard's default, a collector on this
machine, applies only to a signal whose exporter is set to `otlp`.

The service does not start if an endpoint is not a URL or a certificate or key file is not usable. Because an
endpoint always has a scheme, `OTEL_EXPORTER_OTLP_INSECURE` has no effect.

**Before this version** the endpoint was `host:port`, always gRPC and never encrypted. Change
`collector:4317` to `http://collector:4317` and set `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`.

A collector that is slow or down does not slow the service. The log says at most once a
minute that an export failed. Traces and logs that do not fit in the queues are lost, which is not logged.
Stopping takes at most 5 seconds longer.

## Metrics

`/metrics` needs no login. It reveals how many certificates, jobs and deliveries there are over all tenants,
which CAs are in use, when the next certificate expires and how busy the service is, but no names. To keep it
apart, set `CERT_HERDER_METRICS_LISTEN`, for example to `127.0.0.1:9090`. It is then served only there.

These are read from the database, at most every 10 seconds, and **every replica reports the same values**. Use
`max`, not `sum`, over replicas. They are missing while the database cannot be read, which the log says.

| Metric | Labels | Meaning |
|---|---|---|
| `cert_herder_certificates` | `provider_kind`, `status`, `acme_provider`, `challenge_type` | Certificates |
| `cert_herder_certificates_by_expiry` | `expires_in`, `renewal` | Current versions by time left: `expired`, `0-1d`, `1-7d`, `7-14d`, `14-30d`, `30-90d`, `90d+`. Empty ranges are missing. `renewal` is `automatic` if the service will renew it, otherwise `manual`, such as for a version signed for a CSR |
| `cert_herder_certificates_uncollected` | | Certificates whose current version has a key that nobody has downloaded and no destination has received, although an older version was [collected](monitoring-checks.md#renewed-but-not-collected) |
| `cert_herder_uncollected_min_remaining_seconds` | | Time until the first of those older versions expires; negative once it has. Missing without any |
| `cert_herder_next_expiry_timestamp_seconds` | `renewal` | When the next certificate that is still valid expires |
| `cert_herder_acme_in_renewal_window` | | Due for renewal and not being renewed now |
| `cert_herder_revocations_pending` | | Versions that were to be revoked, but [whose CA has not confirmed it](internal-ca.md#revocation), without expired ones. Programs still accept them |
| `cert_herder_jobs` | `kind`, `state` | Stored jobs |
| `cert_herder_jobs_due` | `kind` | Could run, but were not started yet. Includes deliveries that wait for a server that is down |
| `cert_herder_jobs_oldest_due_age_seconds` | `kind` | How long the oldest of these has waited; 0 without any |
| `cert_herder_deliveries` | `state` | Current versions at their destinations |
| `cert_herder_ca_expiry_timestamp_seconds` | `authority_id`, `role`, `state` | When a CA of a [built-in issuer](internal-ca.md) expires. `role` is `issuing` or `root` |
| `cert_herder_ca_certificates_signed` | the same | Certificates that it signed, including expired ones |
| `cert_herder_ca_crl_expiry_timestamp_seconds` | the same | When its latest CRL expires. Missing if the CA expired or its key was deleted |

These count what one process did since it started. Use `sum` over replicas. Each of the durations is a
histogram, with `_count`, `_sum` and `_bucket`.

| Metric | Labels | Meaning |
|---|---|---|
| `cert_herder_job_duration_seconds` | `kind`, `result` | Attempts of jobs: `done`, `postponed`, `retry` or `failed` for good |
| `cert_herder_issuance_duration_seconds` | `kind`, `challenge`, `result` | Orders at a CA: `issue` or `renew`; `issued` or `failed`. `challenge` is `none` for an internal CA |
| `cert_herder_delivery_duration_seconds` | `target`, `operation`, `result` | `deliver`: `written`, `unchanged`, `rejected` or `error`; `inspect`: `read`, `rejected` or `error` |
| `cert_herder_destination_login_refusals_total` | `target` | Logins that a destination refused |
| `cert_herder_auth_refusals_total` | `kind` | Requests with a wrong API key (`api_key`) and refused logins to the web interface (`web_login`). Starts at 0 |
| `cert_herder_imports_total` | `action` | Certificates in imports (`created`, `new_version`, `present`, `skipped`) and single uploads (`uploaded`); not dry runs |
| `cert_herder_outgoing_request_duration_seconds` | `target`, `result` | Requests to `acme`, `vault`, `ldap`, `route53`, `sts`: `ok` or `error` |
| `http_server_request_duration_seconds` | `http_request_method`, `http_route`, `http_response_status_code` | Requests to the service, without `/health` and `/metrics` |

Over OTLP the names have dots and no unit, such as `cert_herder.job.duration`.

### Suggested alerts

[alerts.yaml](alerts.yaml) has rules for Prometheus: certificates that were not renewed or that somebody must
replace, renewed certificates that nobody has collected, failing orders, jobs that failed for good, a stuck queue, refused logins, deliveries that do not
succeed, revocations that a CA does not confirm, CAs that expire soon, CRLs that are not renewed, and missing numbers. `promtool test rules docs/alerts_test.yaml` tests them.

Certificates that live only for a few days are always in the first ranges; leave these out of the first rule if
you have any. An expired certificate that is no longer used alerts until it is deleted from cert-herder.

Prometheus sees no increase in a series that appears with its first event, as those of the durations do. For your
own alerts on single events use `cert_herder_jobs` or `cert_herder_destination_login_refusals_total`, which
start at 0.

## Traces

A request to the service is one trace, and continues that of the caller if it sends `traceparent`. A job has its
own trace, linked to the request that asked for it.

| Span | Meaning |
|---|---|
| `GET /api/v1/certificates/{id}` and so on | A request, by route. The path and query are not recorded |
| `job cert.renew` and so on | An attempt of a job |
| `ca.issue`, `ca.renew` | Obtaining a certificate from an internal CA |
| `acme.issue`, `acme.renew` | Obtaining a certificate, with the steps `acme.account`, `acme.order`, `acme.challenge` (one per name), `acme.finalize` |
| `dns.present`, `dns.clean_up` | Changing TXT records; `dns.wait_in_sync` waits for Route 53 and `dns.wait_public` for public DNS |
| `delivery.deliver`, `delivery.inspect` | One destination |
| `acme POST`, `vault login`, `route53 GetChange`, `ldap bind` and so on | One request to another system |
| `pfx.decode` | The process that opens a PKCS#12 file |
| `db ListCertificates` and so on | One query by name, up to its first row, without SQL and values |

A failed span has `error.type`: a status, a code or the type of the error. Its text is only in the log. The regular
searches for work have no spans.

No trace headers are sent to CAs, AWS, Vault or LDAP servers.

## Logs

Lines that belong to a trace have `trace_id` and `span_id`. Each request makes one line with `method`, `route`,
`status` and `duration_ms`, except for `/health` and `/metrics`. Levels are the same in the export as on standard
output.

## Trying it

`collector.yaml`:

```yaml
receivers:
  otlp:
    protocols:
      grpc: {endpoint: 0.0.0.0:4317}
      http: {endpoint: 0.0.0.0:4318}
exporters:
  debug: {verbosity: detailed}
service:
  pipelines:
    traces: {receivers: [otlp], exporters: [debug]}
    metrics: {receivers: [otlp], exporters: [debug]}
    logs: {receivers: [otlp], exporters: [debug]}
```

    docker run --rm -p 127.0.0.1:4318:4318 -v ./collector.yaml:/etc/otelcol/config.yaml otel/opentelemetry-collector
    OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 cert-herder

For TLS, give the receivers a certificate with `tls: {cert_file: …, key_file: …}`, use `https://` and set
`OTEL_EXPORTER_OTLP_CERTIFICATE` if its CA is your own.
