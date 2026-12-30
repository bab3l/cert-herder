# Deploying cert-herder

One server with Docker Compose: Caddy for TLS, PostgreSQL and one replica of cert-herder. Follow the steps in
order. Each says how to see that it worked.

## What you need

- A Linux server (amd64 or arm64) with Docker Engine, the Compose plugin, git and curl.
- A DNS name for it, here `certs.example.com`, with an IPv4 address record. Do not add an IPv6 (`AAAA`) record: the
  example listens on IPv4 only, for a [reason](#harden).
- Ports 80 and 443 open from those who use cert-herder, and from your CA if you use [HTTP-01](#http-01).
- To deliver certificates: HashiCorp Vault or OpenBao, reachable over HTTPS, with a KV version 2 engine.
- A password manager or similar place, away from this server, for the master key.

Run the commands as root (`sudo -i`), with bash.

## 1. Get the files

```sh
git clone --depth 1 --branch v0.4.1 https://github.com/bab3l/cert-herder.git /root/cert-herder-src
cp -r /root/cert-herder-src/deploy/compose /opt/cert-herder
cp /root/cert-herder-src/docs/alerts.yaml /opt/cert-herder/
cd /opt/cert-herder
```

Check: `ls` shows `compose.yaml`, `Caddyfile` and `backup.sh`. All later commands are run in `/opt/cert-herder`.

## 2. Settings

```sh
cp .env.example .env
chmod 600 .env
```

Get the digest of the image:

```sh
docker buildx imagetools inspect ghcr.io/bab3l/cert-herder:0.4.1
```

Edit `.env`:

- `CERT_HERDER_IMAGE`: replace `REPLACE_WITH_THE_DIGEST` with the hex digits after `Digest: sha256:`. To check that
  this image was built by this repository, see [verifying a release](verifying-releases.md).
- `CERT_HERDER_HOST`: the DNS name of this server.
- `ALLOWED_NETWORKS`: who may use the web interface and the API. List your administrators' addresses, the machine
  that runs Terraform, and everything that downloads certificates. Do not list `0.0.0.0/0`.
- `PROXY_TLS`: leave it empty for a Let's Encrypt certificate. The name must then be public and ports 80 and 443
  open to the internet. For an internal name, write `tls internal` (Caddy makes its own CA), or
  `tls /etc/caddy/tls/fullchain.pem /etc/caddy/tls/key.pem` and put your files in `tls/`.

Check: `docker compose config --quiet` prints nothing.

## 3. Create the secrets

The master key encrypts the private keys in the database. Every secret is a file in `secrets/`, readable only by the
program that needs it.

<!-- run: secrets -->
```sh
image=$(sed -n 's/^CERT_HERDER_IMAGE=//p' .env)
mkdir -p secrets/users
chmod 700 secrets
docker run --rm "$image" generate-master-key > secrets/master.key
openssl rand -hex 24 > secrets/postgres-password
printf 'postgres:5432:*:certherder:%s\n' "$(cat secrets/postgres-password)" > secrets/pgpass
read -rsp 'Password for the user admin (12 characters or more): ' password; echo
{ printf 'admin:'; printf '%s\n' "$password" | docker run --rm -i "$image" hash-password; } > secrets/users/users.txt
unset password
chown 70:70 secrets/postgres-password    # the user of PostgreSQL
chown -R 65532:65532 secrets/master.key secrets/pgpass secrets/users
chmod 400 secrets/master.key secrets/postgres-password secrets/pgpass secrets/users/users.txt
```

Check: `ls -ln secrets secrets/users` shows the four files, and `users.txt` begins with `admin:$2`.

**Now store a copy of the master key away from this server and away from the database backups**
(`cat secrets/master.key`). Without it no stored private key can be recovered. With it and a backup, anyone can read
them all.

## 4. Start

<!-- run: start -->
```sh
docker compose up -d
```

Check, after half a minute:

<!-- run: check -->
```sh
docker compose ps
docker compose logs cert-herder | grep '"msg":"listening"'
```

`ps` shows three services running and the log has the version. From a machine in `ALLOWED_NETWORKS`:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://certs.example.com/health     # 204
```

From a machine that is **not** in `ALLOWED_NETWORKS`, the same command prints `403`. Check this: it is what keeps
the login page away from the internet.

With `tls internal`, clients must trust Caddy's CA. This copies its certificate to `root.crt`; give it to curl with
`--cacert root.crt`, to your browser, and to Terraform:

<!-- run: caddy-ca -->
```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .
```

If something is wrong, `docker compose logs cert-herder caddy` says what.

## 5. Sign in and make the first API key

1. Open `https://certs.example.com` and sign in as `admin` with the password of step 3.
2. Open **API keys**. Enter the name `terraform`, the role `admin`, and an expiry date, for example in one year.
   Create the key.
3. The key (`ch_…`) is shown once. Store it in your password manager. Put the expiry date in your calendar: nothing
   else warns you before an API key expires.

Check, from an allowed machine (`read` keeps the key out of the shell's history):

```sh
read -rs CERT_HERDER_API_KEY; export CERT_HERDER_API_KEY
curl -sS -H "X-API-Key: $CERT_HERDER_API_KEY" https://certs.example.com/api/v1/version
```

It prints the version.

**To replace the key**, before it expires or if it may have leaked: create a second key (`terraform-2027`), give it
to Terraform, run `terraform plan` and see that it works, then revoke the old one on the same page. Keep this key
out of Terraform's own resources. `CERT_HERDER_API_BOOTSTRAP_JSON` can also create a first key at startup, but it
puts the key in the container's environment, so prefer the web interface.

## 6. Certificates

Make issuers, destinations and certificates in the web interface or, better, with Terraform: the
[walkthrough](https://github.com/bab3l/terraform-provider-certherder/blob/main/docs/guides/getting-started.md) goes
from this server to a certificate in Vault. [vault.md](vault.md) has the details of delivery.

An internal CA writes the address of its revocation list into each certificate, from `CERT_HERDER_HOST`
([internal-ca.md](internal-ca.md#revocation)). Caddy serves the lists over plain HTTP too: set the issuer's
`crl_base_url` to `http://certs.example.com`, as many programs do not fetch them over HTTPS.

### HTTP-01

The CA asks for `http://<name in the certificate>/.well-known/acme-challenge/…` on port 80. So, for every such name:

- DNS points the name to this server, or the web server that answers for the name forwards this path to
  `http://certs.example.com`.
- Port 80 is open to the CA. Public CAs connect from anywhere.
- Every replica must be able to answer, and the proxy must try again while one restarts. The example does.

Check: `curl -sS -o /dev/null -w '%{http_code}\n' http://<name>/.well-known/acme-challenge/test` prints `404`, from
outside your network, and `docker compose logs cert-herder` shows the request. HTTP-01 cannot prove wildcard names.

### DNS-01

DNS-01 works with Route 53 only, and needs no open port. Set it up as in [route53.md](route53.md). Give
cert-herder the AWS credentials as a file:

```sh
install -m 400 -o 65532 -g 65532 /dev/null config/aws-credentials
# edit config/aws-credentials: the [default] profile with aws_access_key_id and aws_secret_access_key
echo 'AWS_SHARED_CREDENTIALS_FILE=/etc/cert-herder/aws-credentials' >> .env
docker compose up -d
```

## 7. Back up

`backup.sh` dumps the database to `/var/backups/cert-herder` and keeps 30 days. Make the first one now, and let the
timer make one every day:

<!-- run: backup -->
```sh
./backup.sh
```

```sh
cp cert-herder-backup.service cert-herder-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cert-herder-backup.timer
systemctl list-timers cert-herder-backup.timer
```

Check: the file exists, and the timer has a next run. A failed run shows in
`systemctl status cert-herder-backup.service`.

**Copy the dumps to another machine** with the tool that you use for backups. Keep the master key somewhere else
than the dumps. Also save `.env`, `Caddyfile` and `config/`: without them a new server needs this guide again.

## 8. Practise a restore

Do this now, and after upgrades. It restores the latest dump into a second database, and starts a second
cert-herder on it that cannot reach your Vault or your CAs. It uses the **copy** of the master key that you stored
elsewhere, so it proves that both are good.

Paste the copy into a file (then Ctrl-D):

<!-- run: practise-key -->
```sh
(umask 077; cat > restore.key)
chown 65532:65532 restore.key
```

<!-- run: practise -->
```sh
dump=$(ls /var/backups/cert-herder/*.dump | tail -1)
image=$(sed -n 's/^CERT_HERDER_IMAGE=//p' .env)
docker compose exec -T postgres createdb -U certherder restoretest
docker compose exec -T postgres pg_restore --exit-on-error -U certherder -d restoretest < "$dump"
docker run -d --name restore-test --network "${COMPOSE_PROJECT_NAME:-cert-herder}_db" \
  -v "$PWD/restore.key:/run/secrets/master.key:ro" \
  -v "$PWD/secrets/pgpass:/run/secrets/pgpass:ro" \
  -v "$PWD/secrets/users:/run/users:ro" \
  -e CERT_HERDER_DB_DRIVER=postgres -e PGPASSFILE=/run/secrets/pgpass \
  -e CERT_HERDER_DATABASE_URL='postgres://certherder@postgres:5432/restoretest?sslmode=disable' \
  -e CERT_HERDER_MASTER_KEY_FILE=/run/secrets/master.key \
  -e CERT_HERDER_AUTH_MODE=basic -e CERT_HERDER_BASIC_USERS_FILE=/run/users/users.txt \
  "$image"
```

Check: after a few seconds `docker logs restore-test` has `"msg":"listening"`. With the wrong master key it says
`master key does not match` instead. Then ask it for the certificates, with your API key:

<!-- run: practise-check -->
```sh
docker run --rm --network "${COMPOSE_PROJECT_NAME:-cert-herder}_db" curlimages/curl:8.17.0 \
  -fsS -H "X-API-Key: $CERT_HERDER_API_KEY" http://restore-test:8080/api/v1/certificates
```

The list is the one of your server at the time of the dump. Clean up:

<!-- run: practise-end -->
```sh
docker rm -fv restore-test
docker compose exec -T postgres dropdb -U certherder restoretest
rm restore.key
```

## Restore for real

On a new server, do steps 1 to 4, but in step 3 write the **saved** master key into `secrets/master.key`: leave out
the line with `generate-master-key`. Copy the dump to `/var/backups/cert-herder/`. Then, on any server:

<!-- run: restore -->
```sh
dump=$(ls /var/backups/cert-herder/*.dump | tail -1)     # or the dump that you want
docker compose stop cert-herder
docker compose exec -T postgres dropdb -U certherder certherder
docker compose exec -T postgres createdb -U certherder certherder
docker compose exec -T postgres pg_restore --exit-on-error -U certherder -d certherder < "$dump"
docker compose up -d cert-herder
```

Check: the log has `listening`, you can sign in, and the certificates are there. Then do steps 4 to 6 of
[Restore](operations.md#restore): revoke API keys again that were revoked since, check the destinations, and look for
versions that are newer than the backup. Run `terraform plan` before any `apply`.

## Upgrade and roll back

1. Read the [changelog](../CHANGELOG.md), then make a backup: `./backup.sh`.
2. Get the new files (`git -C /root/cert-herder-src fetch --depth 1 origin tag v<version>`, then compare
   `deploy/compose` with yours).
3. In `.env`, set `CERT_HERDER_IMAGE` to the new version and its digest.
4. `docker compose pull && docker compose up -d`. The database is upgraded at the start.

Check: the log has the new version, and `/api/v1/version` too. Then update the Terraform provider if the
[compatibility table](../README.md#support-and-compatibility) says so.

**Roll back:** an older version cannot use the upgraded database. Set the old image in `.env` again and restore the
dump of step 1 as above. What was made after the dump is lost to the database.

## Monitor

- Metrics are at `127.0.0.1:9090/metrics` on the server, without a login. They are not served through the proxy.
  For a Prometheus on another machine, set `METRICS_BIND=<internal address>:9090` in `.env`, and let only Prometheus
  reach it.
- Use the rules in [alerts.yaml](alerts.yaml) ([metrics](telemetry.md#metrics)):

  ```yaml
  scrape_configs:
    - job_name: cert-herder
      static_configs: [{targets: ["127.0.0.1:9090"]}]
  rule_files: [/opt/cert-herder/alerts.yaml]
  ```

  Check: `curl -s 127.0.0.1:9090/metrics | grep cert_herder_acme_in_renewal_window` prints a line.
- Watch also: `"level":"ERROR"` in `docker compose logs`, the backup timer, the free space of the server, the expiry
  of API keys, and the expiry of your most important certificates from outside, with a check that does not depend
  on cert-herder.

## Harden

- **Who reaches what.** Only `ALLOWED_NETWORKS` reaches the web interface and the API; everybody else gets CRLs and
  HTTP-01 answers. Keep it that way. Caddy cannot limit the number of requests without a plugin, and a flood of
  wrong passwords can keep a user from signing in ([why](operations.md#refused-api-keys-and-logins)).
- **Client addresses.** The allow-list sees the address that connects to Caddy. If another proxy, a load balancer or
  rootless Docker is in front, that is its address, and the list admits everybody behind it. The example listens on
  IPv4 only because Docker shows IPv6 connections as coming from a private address. Check the `403` of step 4 after
  every change of the network.
- **Outgoing connections.** Set `CERT_HERDER_PRIVATE_NETWORKS` in `.env` to the networks of your Vault and private
  CAs, or to `none` if there are none. Leave `CERT_HERDER_CUSTOM_ACME_NETWORKS` unset unless certificates name a
  private CA themselves. See [outgoing connections](operations.md#outgoing-connections).
- **Vault.** Give cert-herder its own AppRole with the [policy](vault.md#set-up-access) for its path only, and bind
  it to the address of this server.
- **The server.** Few people have root or are in the `docker` group: they can read every secret. Keep the server,
  Docker and the images up to date.

## Who signs in

**Users file.** One line per person, `name:hash`; make a hash as in step 3. Edit `secrets/users/users.txt`, or
replace it: no restart is needed. A removed user's session ends within half a minute.

**LDAP instead.** Add to `.env`, put the server's CA in `config/ldap-ca.pem` if the system does not trust it, and run
`docker compose up -d`:

```sh
CERT_HERDER_AUTH_MODE=ldap
CERT_HERDER_LDAP_HOST=ldap.example.com
CERT_HERDER_LDAP_CA_FILE=/etc/cert-herder/ldap-ca.pem
CERT_HERDER_LDAP_BIND_DN=cn=cert-herder,ou=services,dc=example,dc=com
CERT_HERDER_LDAP_BIND_PASSWORD=…
CERT_HERDER_LDAP_BASE_DN=ou=people,dc=example,dc=com
CERT_HERDER_LDAP_ADMIN_GROUP=cn=cert-herder-admins,ou=groups,dc=example,dc=com
```

**Set the administrators' group.** Without it, everybody whom the filter finds is an administrator
([details](web.md#who-can-sign-in)). The bind password has no file setting yet, so it is in `.env`, which only root
reads, and in the container's environment.

### LDAP without TLS

Encrypt it if you can: with a private CA, `CERT_HERDER_LDAP_CA_FILE` is all it takes. If the LDAP server cannot do TLS at all, add:

```sh
CERT_HERDER_LDAP_TLS=none
CERT_HERDER_LDAP_ALLOW_UNENCRYPTED=true
```

**Everybody's password, and the bind password, then cross the network readable.** Whoever can read that traffic can sign in as
an administrator and take every private key, and whoever can change it needs no password at all. Accept this only where
cert-herder and the LDAP server share a network that nobody else is on, or a tunnel such as WireGuard. Give the bind
account no rights but to search. Nothing else becomes less strict, and development mode stays off.

## A private ACME CA

If an ACME server has a certificate from your own CA, put that CA in `config/acme-ca.pem` and add to `.env`:

```sh
LEGO_CA_CERTIFICATES=/etc/cert-herder/acme-ca.pem
LEGO_CA_SYSTEM_CERT_POOL=true    # without this, public CAs are not trusted any more
```

## The command-line client

`cert-herder-cli` is in the image. To [import](import.md) the files in the directory `legacy-certs`, on an allowed
machine with Docker, with your API key in `CERT_HERDER_API_KEY`:

<!-- run: cli -->
```sh
(umask 077; printf '%s\n' "$CERT_HERDER_API_KEY" > key)
sudo chown 65532 key
docker run --rm --entrypoint /usr/local/bin/cert-herder-cli \
  -v "$PWD/legacy-certs:/import:ro" -v "$PWD/key:/key:ro" \
  -e CERT_HERDER_URL=https://certs.example.com -e CERT_HERDER_API_KEY_FILE=/key \
  ghcr.io/bab3l/cert-herder:0.4.1 import --dir /import --dry-run
rm -f key
```

The files must be readable by user 65532. Remove `--dry-run` to import. With your own CA for the server, such as
Caddy's, add `-v "$PWD/root.crt:/root.crt:ro" -e SSL_CERT_FILE=/root.crt`.

## After a crash or a reboot

The containers start again by themselves. What happens to work that was interrupted is described in
[operations.md](operations.md#after-a-crash). Check `docker compose ps` and the log.
