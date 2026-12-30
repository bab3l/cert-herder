# The web interface

Open `CERT_HERDER_PUBLIC_URL` in a browser and sign in. Everyone who can sign in is an administrator of the
default tenant.

- **Certificates** shows what needs attention first, then all certificates with search and filters. What needs
  attention, and a list filtered by a problem or by expiry, begins with the most urgent. A
  certificate's page says when it is renewed and why, and shows its deliveries, its requests with their errors,
  and its history.
- **New certificate** requests one from an issuer, or prepares one that you get from a CA yourself. With a CA of
  your own, such as the [built-in CA](internal-ca.md) or [Vault PKI](vault.md), no proof of domain ownership is needed.
- **Import** takes PEM, DER and PFX files. For a new version of a certificate that you manage by hand, use
  “Upload new version” on its page.
- **Issuers**, **Profiles**, **DNS zones** and **Destinations** hold what certificates refer to. An issuer is an
  ACME CA, Vault PKI or the built-in CA; choose the type when you create it. Client certificates, such as those of
  [monitoring checks](monitoring-checks.md), need a CA of your own. Stored secrets
  are never shown: leave the field empty to keep one. “Log in again now” on a destination ends the wait after a
  refused login.
- A **Built-in CA** issuer's page lists its CAs, what each still does, their warnings and CRL addresses, and has the
  trust bundle to download. **Add a CA** makes one (for home use), starts one for an offline root (download the
  request, upload the signed certificate) or imports one. Activating, revoking, deleting, exporting the root's key
  (once, with a password) and deleting it are confirmed on a page of their own; where something would be lost, a
  second box says what. Only administrators can do these. See [internal-ca.md](internal-ca.md).
- A certificate from your own CA can be **revoked** for a reason, version by version, and you can have a **CSR** of
  a device with its own key signed (paste it or upload it). After a revocation the page shows what was revoked with it
  and which other versions are still valid. A revoked certificate is not renewed; **Issue again** reopens it.
  If the CA has not confirmed a revocation, the page says that programs still accept the version. It is retried
  automatically, and you can repeat it by hand, which you must do to have a replacement ordered. A version revoked for another reason can still be reported as stolen, from the history.
- **Private key**, **PEM bundle with key** and **PFX file** on a certificate's page ask for confirmation and are
  recorded in the **Audit log**. A PFX file is protected by a password that you choose (12 ASCII characters or more,
  entered twice); it is not stored. Use the legacy format only for software that cannot read the modern one,
  because its encryption is weak.
- A certificate's page shows when the current version was last collected: its key downloaded, or delivered to a
  destination. If a renewed version was not collected although the one before was, the page and the list of what
  needs attention say so, and until when the old one works.

If someone else changed what you are editing, nothing is saved: the form shows what is stored now next to what you
entered, and saving again replaces it.

A new API key is shown once. Reloading that page does not make another key.

All times are in UTC. The pages work without JavaScript, which only adds live search and progress, and says when
those could not be fetched.

The web interface uses the HTTP API inside the program, so both have the same rules. What it cannot do, such as
managing consumers and tenants, the API can: see [api/openapi.yaml](../api/openapi.yaml).

## Without a login

With `CERT_HERDER_AUTH_MODE=disabled`, everyone who reaches the pages is an administrator, so use it only for trying
things out. The pages then answer only at `localhost`, loopback addresses such as `127.0.0.1`, and the host in
`CERT_HERDER_PUBLIC_URL`, because another website could otherwise use them through a visitor's browser. The HTTP
API, which needs a key, and ACME challenges answer at every address. A reverse proxy must pass on the `Host`
header, or this protection does not work.

## Behind a reverse proxy

- Set `CERT_HERDER_PUBLIC_URL` to the address that people use. If it starts with `https://`, session cookies are
  sent only over TLS; the `X-Forwarded-Proto` header has no effect. A form that is sent from any other address
  may be refused with “This request came from another website”.
- Set `CERT_HERDER_TRUSTED_PROXIES` to the proxy's address or network. Failed logins are limited for each client
  address, and without this setting all clients have the proxy's. The client is the last address in
  `X-Forwarded-For` that is not a trusted proxy, so what a client writes there itself has no effect. Do not name
  networks that clients are in.
- Let the proxy keep the response headers. They include a strict Content-Security-Policy.

## Who can sign in

Everybody who can sign in is an administrator. With `basic`, these are the users in the file. With `ldap`, they are **all** whom
`CERT_HERDER_LDAP_USER_FILTER` finds, unless you set `CERT_HERDER_LDAP_ADMIN_GROUP` to the DN of a group:

    CERT_HERDER_LDAP_ADMIN_GROUP=cn=cert-herder-admins,ou=groups,dc=example,dc=com

Members are listed in the group's `member`, `uniqueMember` or `memberUid`, and the search account must be able to read
them. Members of groups in the group do not count. For these, Active Directory has a filter:
`CERT_HERDER_LDAP_USER_FILTER=(&(sAMAccountName=%s)(memberOf:1.2.840.113556.1.4.1941:=cn=cert-herder-admins,…))`. Somebody
with the right password who is not a member sees the same message as with a wrong one; the log tells the difference.

## Sessions

A session ends after an hour without use, after 12 hours in any case, and when signing out. It also ends
when the user may no longer sign in, or got a new password in the users file: that is checked at least every 30 seconds while the
session is used, and at its first request after a restart, wherever sessions are kept.

A form that is sent after the session has ended changes nothing. What was entered is not kept; after signing in
you are back at the page of the form.

- `basic`: the users file is read anew for each check, so edit or replace it without a restart. In a container, mount the
  **directory** that holds the file. If only the file is mounted, the container keeps the file that was there when it
  started: an editor or tool that replaces the file, as most do, changes nothing until the container is restarted.
  Overwriting in place (`cat new > users`) works with both.
- `ldap`: the user must still be the same entry, match the filter and be in the administrators' group. A password that was changed in the
  directory does not end sessions. A locked account does so only if the filter excludes locked accounts.
- While the file cannot be read or the LDAP server does not answer, sessions go on for up to 15 minutes after their last
  successful check. Then, and after a restart, pages answer 503 until it works again. The log has the reason. Nobody has to sign in again for that.

Whoever can write to Redis can interfere with sessions, so give it a password and use TLS:
`rediss://:password@host:6379/0`, best in a file named by `CERT_HERDER_SESSION_REDIS_ADDR_FILE`. Characters such as
`@`, `/` and `%` in the password must be written as `%40`, `%2F` and `%25`. `CERT_HERDER_SESSION_REDIS_CA_FILE` names your
own CA. The form `host:port` uses neither password nor TLS and is only for a private network.

Sessions are kept in memory, so a restart ends them. With several replicas, set `CERT_HERDER_SESSION_REDIS_ADDR`
or let the load balancer send each browser to the same replica (sticky sessions). Each replica counts failed
logins on its own.
