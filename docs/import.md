# Importing existing certificates

cert-herder takes over certificates from PEM, DER and PFX (PKCS#12) files. Importing the same files
again is harmless: what is already stored is left alone.

## Moving away from a Git repository

1. **Import.** Look first, then import:

       export CERT_HERDER_URL=https://certs.example.com
       export CERT_HERDER_API_KEY_FILE=~/.cert-herder.key      # role operator or admin
       cert-herder-cli import --dir ./legacy-certs --dry-run
       cert-herder-cli import --dir ./legacy-certs

   Add `--consumer`, `--profile` and `--destination` to say who owns the certificates and where they
   go. To treat parts of the repository differently, import them one directory at a time.
2. **Assign issuers.** Set `issuer_id` on each certificate with `PATCH /api/v1/certificates/{id}`. This
   also changes its `provider_kind` to `acme`. Names are validated with dns-01, which needs a
   [DNS zone](route53.md), unless you also send `"challenge_type": "http-01"`. Until then it is only stored, delivered and watched, not
   renewed.
3. **Deliver** alongside the old process, and compare the results.
4. **Move consumers over** to the new location.
5. **Reissue with new keys.** Everyone who cloned the repository has the old keys.
6. **Revoke** the old certificates once their replacements are in use.
7. **Archive** the repository. Deleting files is not enough: they stay in its history.

## What is imported

| Found | Result |
|---|---|
| Certificate and key | Created, `provider_kind` `manual`, `source` `imported` |
| Certificate without a key | The same. It can be watched but not used elsewhere |
| Newer version of a certificate imported before | New version of it; see below |
| Certificate already stored | Nothing, wherever it is stored |
| Certificate already stored, but without its key | Nothing, reported as `key_not_stored`. Upload it with its key as a new version |
| Older version of another certificate | Skipped |
| Same names as a certificate from another CA | Skipped as `ambiguous`; see below |
| Expired certificate | Skipped, as nothing can use it. Create a certificate with its names to get a new one |
| CA certificate | Stored only in the chain of the certificates it issued |
| Key without a certificate, PKCS#7 (`.p7b`), Java keystore, encrypted PKCS#8 key | Reported, not imported |

A certificate is a **new version** if exactly one imported certificate of the same consumer has the
same names, CA, key type (RSA or ECDSA) and use, and its current version is older. If the new one
lacks a private key that the current version has, even an expired one, it does not count. If several
certificates match, or only one from another CA, it is skipped as `ambiguous`; upload it to the
right one with `POST /api/v1/certificates/{id}/versions`.

Two certificates are from the **same CA** if their issuers have the same organisation and country, so
that a new intermediate makes no difference. If only one issuer has a word like "staging", "test"
or "UAT" in its name, they are not. If your organisation has a test CA whose name does not say so,
import its certificates separately. Issuers without an organisation must have the same name. A self-signed
certificate is never from the same CA as others. If the files themselves hold current certificates
from different CAs for the same names, only a self-signed one is skipped next to one from a CA;
otherwise all of them are, and you import the right one by itself.

Names come from the common name. A certificate whose name is taken is skipped. Import it by itself
through `POST /api/v1/certificates/import`, which accepts a `name`. The consumer's and profile's
permitted names apply as they do for new certificates.

## Exposed keys

The command marks all keys as exposed. Use `--key-exposed=false` only for files that were never
shared. A new version with a new key removes the mark, whether it was uploaded or issued here. If an
upload brings back a key that an earlier version had, the mark is set again. `key_exposed` in the
API overrides both.

## Safety

- The command reads the server address and API key only from the environment or a file, and sends
  keys only over HTTPS, or to the same machine. For a private CA, set `SSL_CERT_FILE`.
- The command first sends only the certificates, and which of them have a key, to learn what the
  server would do. Private keys leave the machine after you confirm, or at once with `--yes`, and
  never with `--dry-run`. Without `CERT_HERDER_URL`, `--dry-run` sends nothing at all.
- PFX passwords come from `--password-file`, one on each line, or `--ask-password`.
- Symbolic links are reported but not followed, and `.git` is not searched.
- A PFX file can be built to keep a decoder busy for hours. Both the command and the server open
  each one in a separate process with limited time and memory: 5 seconds on the server and 30 in
  the command. In that process's environment are no settings, such as the master key.

The command exits with 0 if every certificate still of use is stored with its key, 1 if some are not
or a file could not be read (a `.p7b` counts), and 2 if nothing was tried.
