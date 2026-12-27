# The web interface

Open `CERT_HERDER_PUBLIC_URL` in a browser and sign in. Everyone who can sign in is an administrator of the
default tenant.

- **Certificates** shows what needs attention first, then all certificates with search and filters. A
  certificate's page says when it is renewed and why, and shows its deliveries, its requests with their errors,
  and its history.
- **New certificate** requests one from an issuer, or prepares one that you get from a CA yourself.
- **Import** takes PEM, DER and PFX files. For a new version of a certificate that you manage by hand, use
  “Upload new version” on its page.
- **Issuers**, **Profiles**, **DNS zones** and **Destinations** hold what certificates refer to. Stored secrets
  are never shown: leave the field empty to keep one. “Log in again now” on a destination ends the wait after a
  refused login.
- **Private key** on a certificate's page asks for confirmation and is recorded in the **Audit log**.

If someone else changed what you are editing, nothing is saved: the form shows what is stored now next to what you
entered, and saving again replaces it.

All times are in UTC. The pages work without JavaScript, which only adds live search and progress.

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

## Sessions

A session ends after an hour without use, after 12 hours in any case, and when signing out. Removing a user does
not end a session that has begun.

Sessions are kept in memory, so a restart ends them. With several replicas, set `CERT_HERDER_SESSION_REDIS_ADDR`
or let the load balancer send each browser to the same replica (sticky sessions). Each replica counts failed
logins on its own.
