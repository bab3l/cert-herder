# Security policy

## Reporting a vulnerability

Please do not open a public issue, pull request or discussion for a security problem.

Report it privately: [open a security advisory](https://github.com/bab3l/cert-herder/security/advisories/new)
(the **Security** tab, **Report a vulnerability**). Only the maintainer sees it.

Include the version, how you run it, what an attacker needs and gets, and steps to reproduce. Never send
real private keys, tokens or passwords: replace them with test values.

cert-herder has one maintainer. Expect an answer within 7 days. A fix is released as soon as it is ready,
with an advisory that credits you, unless you prefer not to be named. Please keep the problem private until
then, and tell us if you plan to publish on a certain date.

## Supported versions

Only the latest release gets security fixes. Before 1.0, upgrading to it can include other changes; the
changelog names them.

## What is in scope

Anything that lets someone read a private key or a secret that they should not, act as another user or
tenant, get a certificate that they should not, or stop certificates from being renewed. This covers the
server, the command-line program and the container image.

Not in scope: a server run with `CERT_HERDER_DEV_MODE=true` or `CERT_HERDER_AUTH_MODE=disabled`, which have
no protection by design, and the demonstration Compose files.
