#!/bin/sh
# Scans images with Trivy, and fails on a high or critical vulnerability for which there is a fix.
# usage: scripts/scan-image.sh IMAGE...    With SBOM=FILE, also writes the first image's packages there (SPDX).
#
# To accept a finding for a while, add it to .trivyignore with the reason and a date:
#   # not reachable, because ...
#   CVE-2000-0000 exp:2027-01-31
set -eu
trivy=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
repo=$(cd "$(dirname "$0")/.." && pwd)

scan() {
	docker run --rm -u "$(id -u):$(id -g)" -v "$work:/work" -v "$repo:/repo:ro" -w /repo "$trivy" \
		image --cache-dir /work/cache --input /work/image.tar --no-progress --scanners vuln "$@"
}

status=0
for image; do
	echo "== $image"
	docker save -o "$work/image.tar" "$image"
	scan
	scan --quiet --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 >"$work/gate" || {
		status=1
		echo "$image: high or critical vulnerabilities with a fix:"
		cat "$work/gate"
	}
	if [ -n "${SBOM:-}" ]; then
		scan --quiet --format spdx-json >"$SBOM"
		SBOM=
	fi
done
exit $status
