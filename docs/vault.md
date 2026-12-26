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

2. Give the new secret ID to cert-herder and check that a delivery works.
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

After a refused login cert-herder waits a minute before it tries again, unless its configuration
changes. Vault itself locks a role out for 15 minutes after five refused logins, and then refuses a
correct secret ID too. An administrator can end that early; the commands are under
[Problems](#problems).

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
| An older version of the same certificate | Replaced |
| A newer version of the same certificate | Refused |
| A version of the same certificate whose `sequence` is missing or unreadable, or equal to that of the version being delivered | Refused |
| Another certificate from cert-herder | Refused |
| Anything cert-herder did not write | Refused |

`sequence` decides which version is newer, not the dates in the certificate, so an older certificate
can be put back by delivering it as a new version. If `sequence` was damaged, cert-herder cannot
tell whether it would replace something newer. Delivering the version named in `version_id` again
repairs the entry; otherwise delete it as described below. Delete it too if cert-herder's database
was restored from a backup and Vault holds a later version than the database knows.

Every write names the KV version
it replaces, so a change made at the same moment is noticed and the entry is read again.

To let cert-herder take over a path, first look at what is there, then delete it with
`vault kv delete -mount=secret <path>`. Its older versions can still be restored with
`vault kv undelete` until Vault removes them.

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
| `a newer version of the certificate is already there` | Expected for a late delivery of an old version. After a database restore, or if someone raised `sequence`, delete the entry |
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
