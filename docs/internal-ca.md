# Internal CA

cert-herder can be a certificate authority itself, for names that no public CA signs and for client certificates
(mutual TLS). It makes, renews and delivers these certificates like those from a public CA. If you run HashiCorp
Vault already, [Vault PKI](vault.md) is the alternative.

Whoever has a CA's key can make a certificate for any name that the CA is allowed. So:

- **Never add an internal CA to the trust of browsers or whole computers without a limit.** Use
  `permitted_dns_names`, or give the trust bundle only to the programs that need it.
- For client certificates use an issuer of its own with `client_only`, so that no server can be imitated with it.
- CA keys are encrypted in the database with the master key, and only administrators can manage CAs. Everything
  is in the audit log. Still, somebody who has both the database and the master key has the CA. With an
  [offline root](#setting-up-with-an-offline-root) you can then revoke the CA and keep the root.

An *issuer* of the type `builtin` has one or more CAs:

| State | Signs | In the trust bundle |
|---|---|---|
| `pending` | no; waits for its certificate from an offline root | no |
| `ready` | no | yes |
| `active` | yes; at most one per issuer | yes |
| `retired` | only CRLs | until its last certificate has expired, or an imported CA itself; not once it is revoked |

All requests below need an administrator's API key.

## Setting up at home

    POST /api/v1/issuers
    {"name": "home", "type": "builtin", "config": {}}

    POST /api/v1/issuers/ISSUER_ID/authorities
    {"method": "generate", "subject": {"common_name": "Home CA 2026"},
     "permitted_dns_names": ["home.example.com"], "activate": true}

This makes a root (valid 20 years) and an issuing CA (5 years) with P-384 keys. `lifetime_seconds`,
`root_lifetime_seconds` and `key_type` (`ec256`) change that. With `permitted_dns_names` the CA can sign only for these
domains and names below them, and for no IP addresses. Programs enforce this, not only cert-herder.

**Then take the root's key away.** It is only needed to make another issuing CA below the same root, or to revoke
one. Export it once, with a password of at least 12 characters, and keep file and password apart and offline:

    POST /api/v1/issuers/ISSUER_ID/authorities/CA_ID/root-key
    {"password": "…"}

The answer is a PKCS#12 file (AES-256, 600,000 rounds of PBKDF2). Check that you can open it before you delete the key here; a second export is refused:

<!-- run: check-export -->
```sh
openssl pkcs12 -in root.p12 -passin env:ROOT_PASSWORD -noenc -out root-copy.pem
openssl pkey -in root-copy.pem -noout -check
openssl x509 -in root-copy.pem -noout -subject -enddate -ext basicConstraints
rm root-copy.pem
```

    DELETE /api/v1/issuers/ISSUER_ID/authorities/CA_ID/root-key

Before the key goes, the root's last CRL is signed. It is valid as long as the root.

## Setting up with an offline root

The root's key is made on a computer without a network and never leaves it. These commands were tested with
OpenSSL 3.5. `ROOT_PASSWORD` protects the key; set it with `read -rs ROOT_PASSWORD; export ROOT_PASSWORD`.

<!-- run: create-root -->
```sh
umask 077
mkdir certs
: > index.txt
cat > root.cnf <<'EOF'
[ca]
default_ca = root

[root]
certificate      = root.pem
private_key      = root.key
database         = index.txt
new_certs_dir    = certs
rand_serial      = yes
unique_subject   = no
default_md       = sha384
default_crl_days = 365
policy           = policy
crl_extensions   = crl_ext

[policy]
countryName      = optional
organizationName = optional
commonName       = supplied

[req]
distinguished_name = req_dn
[req_dn]

[root_ext]
basicConstraints     = critical, CA:TRUE, pathlen:1
keyUsage             = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[issuing_ext]
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
nameConstraints        = critical, permitted;DNS:internal.example.com, excluded;IP:0.0.0.0/0.0.0.0, excluded;IP:::/::
# Only for client certificates:
# extendedKeyUsage = clientAuth

[crl_ext]
authorityKeyIdentifier = keyid:always
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc -pass env:ROOT_PASSWORD -out root.key
openssl req -x509 -new -config root.cnf -extensions root_ext -key root.key -passin env:ROOT_PASSWORD \
  -sha384 -days 7300 -subj "/O=Example/CN=Example Root 2026" -out root.pem
```

Change the names, and remove `nameConstraints` only if the CA must sign for every name. Then have cert-herder make
the issuing CA's key:

    POST /api/v1/issuers/ISSUER_ID/authorities
    {"method": "csr", "subject": {"organization": "Example", "common_name": "Example Issuing CA 2026"}}

Save `csr_pem` from the answer as `issuing.csr`, take it to the root and sign it:

<!-- run: sign-csr -->
```sh
openssl req -in issuing.csr -noout -verify -subject
openssl ca -batch -config root.cnf -extensions issuing_ext -passin env:ROOT_PASSWORD \
  -days 1825 -notext -in issuing.csr -out issuing.pem
cat issuing.pem root.pem > chain.pem
```

Send the content of `chain.pem` back, and activate the CA:

    POST /api/v1/issuers/ISSUER_ID/authorities/CA_ID/certificate
    {"certificate_pem": "…"}

    POST /api/v1/issuers/ISSUER_ID/authorities/CA_ID/activate

cert-herder accepts only a certificate for its own key, for a CA with `pathlen:0` and the key usages above, with a
chain up to the self-signed root. Certificates between the two may be in `chain.pem` too.

## Importing a CA

    POST /api/v1/issuers/ISSUER_ID/authorities
    {"method": "import", "certificate_pem": "CA, then its chain up to the root", "private_key_pem": "…", "activate": true}

The same checks apply, and RSA keys of 2048 bits or more are accepted. A root cannot be imported to sign directly.
**cert-herder does not know what the CA signed or revoked before.** Its CRLs contain only its own revocations, so
stop publishing CRLs elsewhere only when the older revoked certificates have expired. For the same reason an imported
CA stays in the trust bundle after a rotation, and its CRL is published, until the CA expires. Delete it (with
`?force=true`) once nobody needs its certificates. The key exists elsewhere: prefer a new CA below the same root.

A CA's key can be in cert-herder only once, whatever the tenant, because each copy would publish a different CRL. All
CAs of a tenant need different subjects, as programs find CAs and CRLs by the name.

## Certificates

Create certificates as usual, with the issuer's ID. The names are those of the certificate, and usage and lifetime
come from its profile (90 days and server without one). The subject is only `CN=` and the first name, or empty if
that is longer than 64 characters or an IP address. No certificate outlives its CA: lifetimes are shortened towards
its end, and signing is refused when less than a third would be left.

If the names of a certificate are changed while a CA, public or internal, signs it, the result is discarded and the job
tried again with the new names, so that a version never has names that were just removed. `sign-csr` answers 409.

### For your own private key

A device that makes its own key can send a CSR. This is allowed for operators, and for the API key of the consumer
that the certificate belongs to:

    POST /api/v1/certificates/CERTIFICATE_ID/sign-csr
    {"csr": "-----BEGIN CERTIFICATE REQUEST-----\n…"}

Only the CSR's public key is used, not its names or extensions. RSA keys need at least 2048 bits.

With a profile, the key must be at least as strong as its `key_type`, but may be of another type:

| `key_type` | Accepted |
|---|---|
| `rsa2048` | every key |
| `ec256` | P-256, P-384, P-521, Ed25519, RSA with 3072 bits or more |
| `ec384` | P-384, P-521, RSA with 7680 bits or more |

cert-herder cannot renew such a certificate, so send a CSR again in time; it counts as `manual` in the
[metrics](telemetry.md).

### Trust bundle

    GET /api/v1/issuers/ISSUER_ID/trust-bundle

has the roots to trust, in PEM. Consumers may read it for their issuers. Fetch it regularly, because it changes with
a rotation. **The answer can be 409 with the code `no_trusted_ca`**: no CA is left to trust, for example because the
only one was revoked. Then stop using the bundle that you have, and refuse all clients until there is a new one. After
any other error keep the old one and try again. Servers send the issuing CA along with their certificate; for the setup of servers that ask for client
certificates see [monitoring checks](monitoring-checks.md#the-site-under-test).

## Rotation

A CA has a `warning` when it has to be replaced: when less than a third of its lifetime is left, or when it would
expire before a new certificate does. The log says so daily.

1. Add a CA as above, without `activate`. To keep the root, use `"same_root_as": "CA_ID"` with `generate` while the
   root's key is here, or `csr` with the offline root. Then the trust bundle stays the same and step 2 is not needed.
2. Wait until every site has the new trust bundle.
3. `POST …/authorities/NEW_CA_ID/activate`. The old CA is retired.
4. Certificates change to the new CA when they are renewed. To do that now, spread over a day:

       POST /api/v1/issuers/ISSUER_ID/renew-certificates
       {"over_seconds": 86400}

   The answer lists those that cannot be renewed automatically.
5. The old root leaves the trust bundle once the last certificate has expired. The CA can then be deleted.

## Revocation

    POST /api/v1/certificates/CERTIFICATE_ID/versions/current/revoke
    {"reason": "key_compromise", "replace": true}

With `replace` a new certificate, with a new key after `key_compromise`, is ordered at once. Without it the
certificate has the status `revoked` and is not renewed: waiting renewals are cancelled, `renew` is refused, and so are
CSRs from the consumer. Only an operator or administrator ends this, with `issue`, `sign-csr`, an upload or `replace`. If a
renewal is running at that moment, its new certificate is thrown away: nobody gets it or its key, and it appears only
in the list of what the CA signed. `replace` then answers 409; send the request again a moment later. Reasons are `unspecified`, `key_compromise`,
`affiliation_changed`, `superseded`, `cessation_of_operation` and `privilege_withdrawn`. Revoking cannot be undone.

After `key_compromise` everything of the tenant with the same key is revoked too: other versions, other certificates
(`other_certificates` in the answer), and what the built-in CA signed for certificates that were deleted
(`other_serials`). The key is never used or signed again, by any internal CA or Vault. Other certificates whose newest
version is among them get the status `revoked` as well, and `replace` orders nothing for them: issue them again. The
answer lists what was `revoked`, and in `still_valid` other versions that programs still accept. A later request with `key_compromise` for a version that was revoked for
another reason does the same, but the CRL keeps the first reason.

The decision is stored in one step before any CA is told. A renewal that ended before it is part of the answer, and one
that ends later is discarded. If Vault then fails or refuses, the answer is an error with the same lists, and the
version has `revocation_pending`: the certificate is `revoked` here and its key is not used again, but **programs still
accept the version**. cert-herder asks Vault again in the background, first after a minute, then less and less often, but at
least once an hour, until Vault confirms or the version expires. It does so too if it stopped before it could ask. You can
send the request again at any time to have it done now. Watch `cert_herder_revocations_pending`, for which there is an
[alert](telemetry.md#suggested-alerts). Deleting the certificate ends the retries.

**A replacement is never ordered in the background.** If the request had `replace`, send it again, also after the
revocation was confirmed, or issue the certificate again.

The issuer that signed a version is the one that is asked, even if the certificate has another one by now. So an issuer
cannot be deleted while versions from it are valid and not revoked, unless you add `?force=true`. After that they can
only be revoked at the CA itself; pending revocations are not retried, but stay listed until the versions expire.

cert-herder remembers what it signed after a certificate is deleted. `GET …/issuers/ISSUER_ID/issued` lists it, and

    POST /api/v1/issuers/ISSUER_ID/revoke
    {"serial": "…", "reason": "superseded"}

revokes by serial number, with the same effects, listed in `certificates`. In the API a revoked version has `revoked_at` and `revocation_reason`.

Each CA has a CRL at `/crl/….crl`, without login. A new one is published right after a revocation and otherwise
daily, and is valid for 7 days. The address is in every certificate if cert-herder knows one: from
`CERT_HERDER_PUBLIC_URL`, unless that is this computer itself, or from the issuer's `crl_base_url`. Set that to a plain
`http://` address if the public one is `https://`, as many programs do not fetch CRLs over HTTPS. CRLs are signed, so
this is safe. Certificates keep the address that they were made with.

**Many programs never check CRLs.** Browsers do not for internal CAs, and nginx, Apache, Go and curl only if
told, some of them only with a file that you update. Where revocation matters, use short lifetimes, for example 7 days,
and check the client's name at the server, so that access can be removed there.

If a CA's key is stolen, revoke the CA:

    POST /api/v1/issuers/ISSUER_ID/authorities/CA_ID/revoke
    {"reason": "key_compromise"}

This retires it and removes its root from the trust bundle, **unless another CA of the issuer has the same root**
(`same_root_as`). With a root of its own, certificates from it stop being trusted where the new bundle is used, so
activate another CA first and renew. With a shared root they are still accepted by every program that does not check the
root's CRL: replace the other CAs too, by one with a new root. The CA's `warning` says which applies. Relying parties learn of it only from the root's CRL, which
cert-herder signs if it has the root's key. An offline root does it like this:

<!-- run: revoke-ca -->
```sh
openssl ca -config root.cnf -passin env:ROOT_PASSWORD -revoke issuing.pem -crl_reason keyCompromise
openssl ca -config root.cnf -passin env:ROOT_PASSWORD -gencrl -out root.crl.pem
```

## Backup and recovery

Back up the database **and** the [master key](../README.md): one without the other cannot restore the CA keys. Keep the
root's file and password, or the offline root's directory, elsewhere.

- **Restored from an old backup:** certificates signed after the backup are unknown and cannot be revoked by
  serial number, and later revocations are forgotten. Revoke again what you know of, or rotate the CA. CRL numbers
  keep rising.
- **Issuing CA lost, root kept:** add a new CA below the same root with `csr`. The exported PKCS#12 file has root and
  key; `openssl pkcs12` extracts them for the commands above. Relying parties keep their trust bundle. Revoke
  the lost CA with the root if somebody else may have its key.
- **Root lost:** existing certificates and the issuing CA work until they expire. Rotate to a new root before.
- **Stopped for days:** CRLs expire after 7 days, and programs that insist on a current CRL then refuse all
  certificates. New ones are signed right after the start.

Deleting a CA destroys its key and its records, so its certificates cannot be revoked any more. That is refused while
one of them is valid, or while the root's last CRL, which goes with it, is still needed to say that a CA is revoked,
unless you add `?force=true`. An issuer can be deleted once it has no CAs.
