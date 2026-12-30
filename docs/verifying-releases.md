# Verifying a release

Releases after 0.3.0 can be verified. GitHub holds a signed statement (an artifact attestation) of which
workflow built the image, from which commit, and another with the list of the packages in it (SBOM, SPDX).
You need the [GitHub CLI](https://cli.github.com/) 2.49 or later, signed in with `gh auth login`.

## Where the image was built

Use the version that you deploy:

```sh
image=ghcr.io/bab3l/cert-herder:0.4.0
gh attestation verify "oci://$image" --repo bab3l/cert-herder \
    --signer-workflow bab3l/cert-herder/.github/workflows/container.yml \
    --source-ref "refs/tags/v${image##*:}"
```

It fails if the image was not built by this repository's workflow from the tag of that version. A tag of an
image can be moved, so deploy the digest that was verified, which the command prints:
`ghcr.io/bab3l/cert-herder@sha256:…`.

## What is in the image

```sh
gh attestation verify "oci://$image" --repo bab3l/cert-herder \
    --predicate-type https://spdx.dev/Document/v2.3 \
    --format json --jq '.[0].verificationResult.statement.predicate' >cert-herder.spdx.json
```

The list is that of the linux/amd64 image; the arm64 image is built from the same modules and base. A scanner
can read the file, for example `trivy sbom cert-herder.spdx.json`.

## The base image

The image is `distroless/static`: the two programs, CA certificates and time zones, without a C library or a
shell. Every release is scanned before it is pushed, and is not published with a high or critical vulnerability
for which there is a fix. A vulnerability found later shows in your own scanner; the newest release is also
scanned weekly.
