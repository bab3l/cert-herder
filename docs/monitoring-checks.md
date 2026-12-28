# Client certificates for monitoring checks

A site or API can require a client certificate (mutual TLS), so that only your monitoring may call it.
cert-herder makes and renews those certificates from an internal CA (the
[built-in CA](internal-ca.md) or [Vault PKI](vault.md)). It does not log in to Icinga, Datadog or New Relic: somebody, or a
[script](#fetching-on-a-host), installs each renewed certificate there.

## Setting up

Use **one consumer and one certificate per platform or check**, never a shared one. Then one can be revoked
alone, and an API key can fetch only its own key.

1. A profile for client certificates: valid 90 days, renewed 30 days before they expire. The long overlap
   leaves time for installing by hand. All requests need an administrator's API key.

       POST /api/v1/profiles
       {"name": "monitoring", "usage": "client", "key_type": "ec256", "lifetime_seconds": 7776000,
        "renewal_lead_seconds": 2592000, "name_patterns": ["*.checks.internal"]}

2. A consumer for the platform, limited to its names, the profile and the internal CA's issuer:

       POST /api/v1/consumers
       {"name": "icinga", "name_patterns": ["icinga-*.checks.internal"],
        "profile_ids": ["PROFILE_ID"], "issuer_ids": ["ISSUER_ID"]}

3. The certificate, then `POST /api/v1/certificates/CERTIFICATE_ID/issue`:

       POST /api/v1/certificates
       {"name": "icinga-web1", "provider_kind": "internal", "domains": ["icinga-web1.checks.internal"],
        "consumer_id": "CONSUMER_ID", "profile_id": "PROFILE_ID", "issuer_id": "ISSUER_ID", "renewal_enabled": true}

4. An API key for whoever collects it. It expires; replace it in time.

       POST /api/v1/credentials
       {"name": "icinga-collect", "role": "consumer", "consumer_id": "CONSUMER_ID", "expires_at": "2027-01-01T00:00:00Z"}

## Collecting

Store the API key in a file that only the collecting user can read, such as `/etc/cert-herder/api-key.header`,
holding the line `X-API-Key: ...`. This keeps it out of the process list.

PEM, with the certificate, its chain and the key in one document:

    curl -fsS -H @api-key.header -o client.pem \
      "$CERT_HERDER_URL/api/v1/certificates/$ID/versions/current/bundle.pem?key=true"

Without `?key=true` there is no key, nothing is written to the audit log, and it does not count as collected.
`/versions/current/private-key` gives the key alone.

PFX, for Windows, Java and browsers:

    openssl rand -hex 16 > pfx-password        # keep it with the file
    printf '{"password":"%s"}' "$(cat pfx-password)" |
      curl -fsS -H @api-key.header -H 'Content-Type: application/json' --data-binary @- -o client.pfx \
        "$CERT_HERDER_URL/api/v1/certificates/$ID/versions/current/pfx"

The password needs 12 to 256 ASCII characters, because it is all that protects the key in the file, and
Java cannot open a file whose password has others. The default
format, `modern` (AES-256, SHA-256), is read by OpenSSL 1.1.1, Java 12 and Windows Server 2019 and later.
`"format": "legacy"` (3DES, SHA-1) is **weak**: use it only for software that cannot read `modern`, and
protect the file by other means.

Every key download is recorded in the audit log.

## Renewed but not collected

A version is *collected* when its private key is downloaded (PEM, PFX or bundle) or when it is delivered to a
destination. A certificate is *uncollected* when its current version was not collected although an older one
was: something still uses the old one and will fail when it expires. The API shows `uncollected_since` and
`collected_at`, and there are [metrics and an alert](telemetry.md). Certificates that were never collected,
have no stored key (made from your own request) or are revoked are not reported. Reading an old version's
key, or downloading a certificate without its key, does not help.

cert-herder cannot know whether what was downloaded was installed. Downloads made with version 0.1.0 were not
recorded this way, so a certificate that was only downloaded then is reported only after it has been collected
again and then renewed.

## Fetching on a host

This script fetches the current certificate and key if they changed, checks them, and switches to them in one
step: programs use `DIRECTORY/current/fullchain.pem` and `DIRECTORY/current/key.pem`, which always belong
together. It needs `curl` (7.55 or later), `openssl` and `mv -T` (GNU or BusyBox). Save it as
`/usr/local/bin/cert-herder-fetch` and run it at least daily, from a systemd timer or cron.

<!-- fetch-script -->
```sh
#!/bin/sh
# usage: cert-herder-fetch CERTIFICATE_ID DIRECTORY [COMMAND...]
# COMMAND, for example "systemctl reload nginx", runs after a new version, and again next time if it failed.
# CERT_HERDER_URL is required. CERT_HERDER_GROUP may name a group that can read the key.
set -eu
url=${CERT_HERDER_URL:?}
header=${CERT_HERDER_KEY_FILE:-/etc/cert-herder/api-key.header}
id=$1 dir=$2
shift 2
umask 027
mkdir -p "$dir"
api() { curl --fail --silent --show-error --max-time 60 --header "@$header" "$@"; }

# Asking for the certificate alone does not read the key.
version=$(api --output /dev/null --dump-header - "$url/api/v1/certificates/$id/versions/current/bundle.pem" |
    tr -d '\r' | awk 'tolower($1) == "x-certificate-version:" { print $2 }')
[ -n "$version" ] || { echo "cannot read the current version" >&2; exit 1; }
previous=$(readlink "$dir/current" || true)

if [ "$previous" != "$version" ]; then
    new=$(mktemp -d "$dir/.new.XXXXXX")
    trap 'rm -rf "$new"' EXIT
    api --output "$new/bundle" "$url/api/v1/certificates/$id/versions/$version/bundle.pem?key=true"
    sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$new/bundle" >"$new/fullchain.pem"
    openssl pkey -in "$new/bundle" -out "$new/key.pem"
    rm "$new/bundle"
    # The key must fit the certificate, and the certificate must not have expired.
    public=$(openssl x509 -in "$new/fullchain.pem" -noout -pubkey)
    [ "$public" = "$(openssl pkey -in "$new/key.pem" -pubout)" ] || { echo "key does not fit" >&2; exit 1; }
    openssl x509 -in "$new/fullchain.pem" -noout -checkend 0 >/dev/null
    chmod 750 "$new"
    chmod 640 "$new"/*.pem # openssl makes the key readable by its owner only
    if [ -n "${CERT_HERDER_GROUP:-}" ]; then chgrp -R "$CERT_HERDER_GROUP" "$dir" "$new"; fi
    rm -rf "${dir:?}/$version"
    mv "$new" "$dir/$version"
    : >"$dir/command-pending"
    rm -f "$dir/.link"
    ln -s "$version" "$dir/.link"
    mv -T "$dir/.link" "$dir/current" # replaces the old link in one step
    for old in "$dir"/*-*-*-*-*; do # keep this version and the one before
        case ${old##*/} in "$version" | "$previous") ;; *) rm -rf "$old" ;; esac
    done
fi

if [ -e "$dir/command-pending" ]; then
    if [ $# -gt 0 ]; then "$@"; fi
    rm "$dir/command-pending"
fi
```

For example:

    CERT_HERDER_URL=https://cert-herder.internal CERT_HERDER_GROUP=nagios \
      cert-herder-fetch "$ID" /etc/monitoring-certs/web1

Fetching counts as collecting. If the command fails, the script exits with an error, so watch the timer.

## Renewing with overlap

cert-herder renews 30 days before the old certificate expires, and the old one stays valid until then. Sites
accept both, because they trust the CA and check the name, not one certificate. So: fetch or upload the new
one, see that the check still passes, and be done. The [alert](telemetry.md) fires when a renewed certificate
is uncollected and the old one has less than 14 days left.

## Icinga

The plugins read the files each time they run, so no reload is needed. With an agent
(`command_endpoint`), the files and the script belong on the agent's host, readable by the user Icinga runs as
(`nagios` or `icinga`, depending on the distribution).

With [`check_http`](https://icinga.com/docs/icinga-2/latest/doc/10-icinga-template-library/#plugin-check-command-http):

```
apply Service "web1-mtls" {
  check_command = "http"
  vars.http_vhost = "web1.example.com"
  vars.http_ssl = true
  vars.http_sni = true
  vars.http_clientcert = "/etc/monitoring-certs/web1/current/fullchain.pem"
  vars.http_privatekey = "/etc/monitoring-certs/web1/current/key.pem"
  assign where host.name == "web1"
}
```

`check_http` does **not verify the server's certificate**. Prefer
[`check_curl`](https://icinga.com/docs/icinga-2/latest/doc/10-icinga-template-library/#plugin-check-command-curl),
which does when it is given a CA file (the one that signed the *server's* certificate):

```
apply Service "web1-mtls" {
  check_command = "curl"
  vars.curl_vhost = "web1.example.com"
  vars.curl_tls = true
  vars.curl_sni = true
  vars.curl_client_certificate_file = "/etc/monitoring-certs/web1/current/fullchain.pem"
  vars.curl_client_certificate_key_file = "/etc/monitoring-certs/web1/current/key.pem"
  vars.curl_ca_cert_file = "/etc/ssl/certs/ca-certificates.crt"
  assign where host.name == "web1"
}
```

The plugin options behind these (`-J`, `-K`, `--ca-cert`) were tried with monitoring-plugins 2.4.0. The
`curl` command needs an Icinga and monitoring-plugins that ship `check_curl`. To also warn before the client
certificate expires, watch `uncollected` in cert-herder rather than in Icinga.

## Datadog

Datadog's [HTTP tests](https://docs.datadoghq.com/synthetics/api_tests/http_tests/) (advanced options) take a
client certificate (`.crt`) and private key (`.key`) in PEM; its
[browser tests](https://docs.datadoghq.com/synthetics/browser_tests/) take PEM files too and apply them to the
domains you name. Split the bundle:

    sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' client.pem > client.crt
    openssl pkey -in client.pem -out client.key

Upload both in each test that needs them, and again after every renewal. The key is then stored by Datadog:
use a certificate that is for Datadog only. Datadog's API has a `config.request.certificate` field
([API reference](https://docs.datadoghq.com/api/latest/synthetics/)), which could automate this; cert-herder
does not do it.

The upload is per test, for private locations too. If the *site's* certificate comes from a private CA,
a [private location needs that CA](https://docs.datadoghq.com/synthetics/platform/private_locations/#root-certificates)
in `/etc/datadog/certs`. Do not use "Ignore server certificate error" to get around it.

Not confirmed in Datadog's documentation: whether it accepts an encrypted key, and whether it sends
intermediate certificates from the `.crt` file. If it does not, give the site the intermediate CA
too: the certificates after the first in `client.crt`. The built-in CA's trust bundle has only roots. Check a
test run after the first upload.

## New Relic

New Relic documents client certificates for
[private locations](https://docs.newrelic.com/docs/synthetics/synthetic-monitoring/private-locations/job-manager-configuration/#mtls-client-certificates)
(synthetics job manager), for scripted API and scripted browser monitors. Ping monitors cannot use them.
Mount a directory to `/var/lib/newrelic/synthetics/client-cert` with PEM files and a `cert-map.json` that maps
host names to them:

```json
{"web1.example.com": {"cert": "web1.crt", "key": "web1.key"}}
```

Each client certificate needs its own common name, which one certificate per check gives you. Certificates
are read when containers start, so restart the job manager after a renewal, for example with the script above:

    cert-herder-fetch "$ID" /etc/monitoring-certs/web1 sh -c '
      cd /etc/newrelic-client-certs &&
      cp /etc/monitoring-certs/web1/current/fullchain.pem web1.crt &&
      cp /etc/monitoring-certs/web1/current/key.pem web1.key &&
      chown 2000 web1.crt web1.key && docker restart synthetics-job-manager'

A private CA of the site's certificate goes into `/var/lib/newrelic/synthetics/certs` (`.pem`, CA
certificates only).

**Public locations:** the documentation above covers only private locations. A
[New Relic blog post in Japanese](https://newrelic.com/jp/blog/how-to-relic/synthetics-client-certificate)
appears to pass certificate and key as request options in a scripted API monitor, but we could not open or
confirm it, nor how the key would be stored safely. Plan on a private location.

## The site under test

Accepting any certificate of your CA is not enough: **check the client's name too**. Give the server the
[trust bundle](#trust-bundle) of the internal CA, and nothing else, as client CA. A certificate that goes
through an intermediate needs a verification depth of 2 or more. When a check no longer needs access, remove
its name.

### Trust bundle

    curl -fsS -H @api-key.header -o client-ca.pem "$CERT_HERDER_URL/api/v1/issuers/$ISSUER_ID/trust-bundle"

It changes when the CA is [rotated](internal-ca.md#rotation); fetch it again before the new CA is activated.
If the answer has the status 409 and the code `no_trusted_ca`, all CAs were revoked, removed or have expired. Then
remove the old file's CAs from the server, so that it accepts no client, instead of keeping the file.

The examples below were tested with certificates from a root and an intermediate CA: the named client got in,
another client of the same CA and a request without certificate did not (Traefik differs, see there).

### nginx

`$ssl_client_s_dn` is the subject; the certificates here have only a common name. Check yours with
`openssl x509 -noout -subject`.

```nginx
map $ssl_client_s_dn $client_allowed {
    default                          0;
    "CN=icinga-web1.checks.internal" 1;
}
server {
    listen 443 ssl;
    server_name web1.example.com;
    ssl_certificate     /etc/nginx/tls/server-fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/server.key;

    ssl_client_certificate /etc/nginx/tls/client-ca.pem;
    ssl_verify_client      on;
    ssl_verify_depth       2;

    location / {
        if ($client_allowed = 0) { return 403; }
        proxy_pass http://app;
    }
}
```

### Apache

```apache
<VirtualHost *:443>
    ServerName web1.example.com
    SSLEngine on
    SSLCertificateFile    /etc/apache2/tls/server-fullchain.pem
    SSLCertificateKeyFile /etc/apache2/tls/server.key

    SSLCACertificateFile /etc/apache2/tls/client-ca.pem
    SSLVerifyClient      require
    SSLVerifyDepth       2

    <Location "/">
        Require expr "%{SSL_CLIENT_SAN_DNS_0} in { 'icinga-web1.checks.internal' }"
    </Location>
</VirtualHost>
```

### Caddy

```caddyfile
https://web1.example.com {
	tls /etc/caddy/tls/server-fullchain.pem /etc/caddy/tls/server.key {
		client_auth {
			mode require_and_verify
			trust_pool file /etc/caddy/tls/client-ca.pem
		}
	}
	@unknown not vars {http.request.tls.client.san.dns_names.0} icinga-web1.checks.internal
	respond @unknown 403
	reverse_proxy app:8080
}
```

### Traefik

Traefik verifies the CA but **has no rule that checks the client's name**, as far as its
[middlewares](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/passtlsclientcert/)
go: every certificate of the CA gets through. Forward the name and let the application check it, or use an
issuer whose CA is only for this site. The header `X-Forwarded-Tls-Client-Cert-Info` is URL-encoded and lists
the client's subject first, then those of any intermediate it sent.

```yaml
tls:
  options:
    monitoring:
      clientAuth:
        caFiles: [/etc/traefik/tls/client-ca.pem]
        clientAuthType: RequireAndVerifyClientCert
http:
  routers:
    web1:
      rule: Host(`web1.example.com`)
      service: app
      middlewares: [client-name]
      tls:
        options: monitoring
  middlewares:
    client-name:
      passTLSClientCert:
        info:
          subject:
            commonName: true
```
