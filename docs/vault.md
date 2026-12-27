# Delivering certificates to Vault

cert-herder writes certificates to a key/value (KV) **version 2** secrets engine in HashiCorp Vault
or OpenBao. For OpenBao, use `bao` instead of `vault` in the commands below.

The examples use a KV mount called `secret` and the path template `certs/{consumer}/{name}`.
Commands in the setup sections need an administrator's token.

## Set up access

If there is no KV version 2 mount yet:

```sh
vault secrets enable -path=secret -version=2 kv
```

Version 1 is not supported: it cannot make a write conditional, so an old certificate could replace a
new one. `vault kv enable-versioning <mount>` converts a version 1 mount. Policies and direct API
calls then need the `/data/` paths used here.

### Policy

KV version 2 has `data/` between the mount and the path. The `vault kv` commands hide it, but
policies must include it. Save this as `cert-herder.hcl`:

```hcl
path "secret/data/certs/*" {
  capabilities = ["create", "read", "update"]
}
```

That is everything cert-herder needs. It cannot delete or list entries, or see anything outside
`certs/`. It reads an entry before writing, to avoid replacing something it should not, so do not
remove `read`.

```sh
vault policy write cert-herder cert-herder.hcl
```

### AppRole

```sh
vault auth enable -max-lease-ttl=2160h approle

vault write auth/approle/role/cert-herder \
    token_policies=cert-herder \
    token_ttl=1h \
    token_max_ttl=24h \
    secret_id_ttl=2160h

vault read -field=role_id auth/approle/role/cert-herder/role-id
vault write -f -field=secret_id auth/approle/role/cert-herder/secret-id
```

The first command allows secret IDs to last 90 days. Without it Vault silently cuts
`secret_id_ttl` to the server's maximum, 32 days by default. If AppRole is already enabled, use
`vault auth tune -max-lease-ttl=2160h approle`.

Give each tenant a role of its own: Vault locks a role after refused logins, whoever caused them, and
cert-herder counts them for each tenant separately. Several destinations of one tenant can share a role.

Give cert-herder the role ID and the secret ID. Treat the secret ID as a password. To accept it only
from cert-herder's own addresses, add `secret_id_bound_cidrs` and `token_bound_cidrs` to the role.

cert-herder logs in when it first needs Vault, renews its token while it is in use and logs in again
when the token expires or is revoked. Keep the `default` policy on the role (it is there unless
`token_no_default_policy` is set): it lets a token renew and look up itself. Without it cert-herder
logs in more often.

A fixed token also works, but it is renewed only while cert-herder is using it, and nothing replaces
it once it expires. Use one for development only.

## Rotate the secret ID

A role can have several secret IDs, so rotation needs no downtime. With the setup above each one
expires after 90 days, and deliveries then wait until there is a new one.

1. Create a new secret ID and note its accessor, which identifies it but cannot be used to log in:

   ```sh
   vault write -f auth/approle/role/cert-herder/secret-id
   ```

2. Give the new secret ID to every destination that uses the role, and check that a delivery works.
3. Find and remove the old one:

   ```sh
   vault list auth/approle/role/cert-herder/secret-id
   vault write auth/approle/role/cert-herder/secret-id-accessor/lookup secret_id_accessor=<accessor>
   vault write auth/approle/role/cert-herder/secret-id-accessor/destroy secret_id_accessor=<accessor>
   ```

Tokens obtained with the old secret ID keep working until they expire, after 24 hours at most here.
If the secret ID was exposed, revoke them as well. This revokes every AppRole token, of other roles
too; the applications using them have to log in again, which cert-herder does by itself:

```sh
vault token revoke -mode=path auth/approle
```

If Vault refuses the secret ID, `login_error` of the destination says so, even while deliveries still work
with the token from an earlier login.

cert-herder uses a new secret ID at once; [otherwise](#when-cert-herder-delivers) it waits between
refused logins. Vault itself locks a role out for 15 minutes after five refused logins, and then refuses a
correct secret ID too. An administrator can end that early; the commands are under
[Problems](#problems).

## When cert-herder delivers

Each new version is delivered at once to every destination of its certificate. Every 30 seconds
cert-herder also looks for deliveries that are missing: after a crash, or because a destination, its
settings or a path changed. `GET /api/v1/certificates/{id}/deliveries` shows the state of each:

| State | Meaning |
|---|---|
| `pending` | Not delivered yet. After an error, `last_error` has the reason and cert-herder keeps trying |
| `delivered` | The entry holds the current version |
| `failed` | Vault or cert-herder refused it. Nothing is tried until there is a new version, the path or destination changes, or you ask for it. If the version was there before, cert-herder looks again every 6 hours, and it recovers by itself |
| `drifted` | Someone changed or deleted the entry, and it is not repaired yet |
| `superseded` | An older version that is no longer needed there |

`delivery_state` of the certificate is the worst of these for its current version. The metric
`cert_herder_deliveries` counts them, with `retrying` for a `pending` one that had an error.

- **Errors** are retried after 1, 2, 4 minutes and so on up to an hour, or up to 5 minutes if Vault is
  sealed or cannot be reached, for as long as it takes, and at once when the destination is changed.
- **A slow or unavailable server** gets at most two of a tenant's certificates at a time from each
  replica. After a request without an answer cert-herder asks `sys/health`, and if need be a second path. If neither gets an answer below 500, the server gets nothing for 30 seconds, then one certificate to find out whether it is back,
  and after further failures nothing for up to 5 minutes at a time. In all
  other cases, and after a 429 or 5xx answer, only that destination waits like this. Certificates that wait have
  no `last_error` of their own if they were never tried. However many there are, they do not delay other
  servers, except that two servers that do not answer can take all of a tenant's four places until the
  first requests time out, for up to 2 minutes.
- **A refused login** holds up everything for that destination, so that many certificates do not
  lock the role out. cert-herder tries again after 90 seconds, after 4 more minutes and then every
  16 minutes, and at once when the destination is changed. All of a tenant's destinations with the same
  address, namespace, auth mount and role ID count together, on every replica. Secret IDs that were refused
  before use at most three of the four attempts that are safe, so that a new one can be tried at once. If
  that is refused too, the next new one waits until 16 minutes after the last refusal.
  If more than three secret IDs of a role are wrong, they take turns, three every 16 minutes.
  When a login works, all destinations with the same credentials go on at once.
  A login without a clear answer, such as one that timed out, may have been refused, so it counts too until
  another works. After four of them, or three with one secret ID, the next waits 16 minutes.
  To avoid that, cert-herder asks `sys/health` before its first login and after one without an answer, and waits
  while the server is down. If that fails, it asks `auth/token/lookup-self` without a token, in case a proxy blocks
  only the first. A proxy that lets neither through (no answer, or a 5xx one) delays the first login after a start
  or a change by 5 to 10 minutes, and again after a login without an answer.
  Logins that others make with the role are not counted, nor is a server recognised under a second name.
- **Existing entries are checked** every 6 hours. A changed or deleted entry is written again, but at
  most once in 24 hours: if something else keeps writing there, the state stays `drifted`.

`POST /api/v1/certificates/{id}/deliver` delivers at once, also after `failed`. It does not hurry a
refused login. To retry that, and everything else at the destination, without changing anything, send
`PATCH /api/v1/destinations/{id}` with `{}`. Do that after repairing a role in Vault, or wait for the next
attempt.

After a path changes, or a certificate or destination is removed, the old entry stays in Vault.
cert-herder may not delete entries, so do that yourself.

### Versions without a private key

If cert-herder does not have the key, as with a certificate made from your own CSR, the entry gets an
empty `private_key`, and the delivery shows `has_private_key: false`. Such a version does not replace
an entry that has a key, because consumers that load both would break. The delivery is then `failed`;
delete the entry and deliver again if you want it without a key.

## What an entry contains

| Field | Content |
|---|---|
| `certificate` | The certificate, PEM |
| `chain` | Intermediate certificates, PEM; can be empty |
| `fullchain` | `certificate` followed by `chain`; what most servers want |
| `private_key` | The private key, PEM; empty if cert-herder does not have it |
| `names` | List of names in the certificate |
| `not_after` | Expiry time, such as `2027-03-01T00:00:00Z` |
| `fingerprint` | SHA-256 of the certificate, lower-case hex |
| `certificate_id`, `version_id` | cert-herder's own identifiers |
| `sequence` | Number of the version: 1 for a certificate's first, higher for later ones |

Each PEM field that is not empty ends in exactly one newline, so fields can be joined as they are.

There is no PFX: it would hold the same key, next to its own password. Make one where it is needed:

```sh
vault kv get -mount=secret -field=fullchain certs/web-team/www.example.com > fullchain.pem
(umask 077 && vault kv get -mount=secret -field=private_key certs/web-team/www.example.com > key.pem)
openssl pkcs12 -export -in fullchain.pem -inkey key.pem -out www.pfx
```

A wildcard certificate is stored with `_wildcard` for the `*`: `*.example.com` is at
`certs/web-team/_wildcard.example.com`.

## Read an entry

Give each consumer read access to its own part of the tree only:

```hcl
path "secret/data/certs/web-team/*" {
  capabilities = ["read"]
}
```

Command line and HTTP:

```sh
vault kv get -mount=secret certs/web-team/www.example.com
curl -sS -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/secret/data/certs/web-team/www.example.com"
```

Take the certificate and the key from **one** read. Two reads can fall on either side of a renewal
and give a key that does not match. The openssl example above has that weakness; run it again if
openssl reports that the key does not match.

On a server, let Vault Agent keep the files up to date. A single file with key and certificates can
never be mismatched, and nginx, HAProxy and others accept one:

```hcl
template {
  contents    = <<-EOT
    {{- with secret "secret/data/certs/web-team/www.example.com" -}}
    {{ .Data.data.private_key }}{{ .Data.data.fullchain }}
    {{- end -}}
  EOT
  destination = "/etc/ssl/private/www.example.com.pem"
  perms       = "0600"
  exec {
    command = ["systemctl", "reload", "nginx"]
  }
}
```

Vault Agent looks for a new version every five minutes unless `static_secret_render_interval` says
otherwise.

## How cert-herder treats existing entries

| At the path | Delivery |
|---|---|
| Nothing, or a deleted entry | Written |
| The same version, unchanged | Nothing is written, so no new KV version appears |
| The same version, changed by someone | Written again |
| An older version of the same certificate | Replaced, unless it has a private key and the new one does not |
| A newer version of the same certificate | Refused |
| A version of the same certificate whose `sequence` is missing or unreadable, or equal to that of the version being delivered | Refused |
| Another certificate from cert-herder | Refused |
| Anything cert-herder did not write | Refused |

`sequence` decides which version is newer, not the dates in the certificate, so an older certificate
can be put back by storing it as a new version. If `sequence` was damaged, cert-herder cannot
tell whether it would replace something newer. If `version_id` names the current version, delivering
again repairs the entry; otherwise delete it as described below. Delete it too if cert-herder's database
was restored from a backup and Vault holds a later version than the database knows.

Every write names the KV version
it replaces, so a change made at the same moment is noticed and the entry is read again.

To let cert-herder take over a path, first look at what is there, then delete it with
`vault kv delete -mount=secret <path>`. Its older versions can still be restored with
`vault kv undelete` until Vault removes them. Then deliver again.

KV version 2 keeps old versions, private keys included: 10 of them by default. To keep fewer:

```sh
vault kv metadata put -mount=secret -max-versions=2 certs/web-team/www.example.com
```

## Problems

| Message | Meaning |
|---|---|
| `permission denied` | The policy does not cover the path. Check that it has `data/` |
| `preflight capability check returned 403` | The mount does not exist, or the policy covers nothing in it |
| `is not a KV version 2 mount` | The mount is version 1, another engine, or part of a longer mount path |
| `vault login failed` | Vault does not accept cert-herder's credentials. With `invalid role or secret ID`, the secret ID is wrong, expired or destroyed: create a new one. Deliveries are tried again, so none are lost |
| `this version has no private key` | See [versions without a private key](#versions-without-a-private-key) |
| `someone had changed or deleted the entry` | It was repaired. Find out who writes there |
| `a newer version of the certificate is already there` | The database was restored from a backup, or someone raised `sequence`. Delete the entry and deliver again |
| `no readable sequence`, `with the same sequence` | See [existing entries](#how-cert-herder-treats-existing-entries) |
| `Vault is sealed` | Unseal Vault. cert-herder keeps trying |
| `unexpected redirect` | A standby server answered. Use the address of the load balancer or active server |
| `certificate signed by unknown authority` | Give cert-herder the CA certificate that signed Vault's certificate |

If Vault has locked the role out, the lock can be removed with the accessor of the auth method and
the role ID:

```sh
vault read sys/locked-users
vault read -field=accessor sys/auth/approle
vault write -f sys/locked-users/<accessor>/unlock/<role_id>
```
