#!/usr/bin/env bash
# Sends generated requests to a throwaway server with Schemathesis, and fails on a server error or an answer
# that api/openapi.yaml does not describe. The server has SQLite and a network without a way out, so that
# nothing it is told to do reaches a CA, a DNS provider or a Vault.
#
# Needs Docker and OpenSSL, and Go unless API_FUZZ_BIN names a static build of the server. Takes a few minutes.
set -uo pipefail
cd "$(dirname "$0")/.." || exit

schemathesis=schemathesis/schemathesis:4.36.5@sha256:99257264f68626e01d55a07478fc8a58f4f6a4a09d1899c1ddc5a98fb3239ba4
name=cert-herder-api-fuzz-$$
work=$(mktemp -d)
chmod 755 "$work" # the containers run as another user

cleanup() {
	docker rm -fv "$name"-{server,client} >/dev/null 2>&1
	docker network rm "$name" >/dev/null 2>&1
	rm -rf "$work"
}
trap cleanup EXIT
die() { echo "$*" >&2; exit 1; }

bin=${API_FUZZ_BIN:-$work/cert-herder}
if [[ -z "${API_FUZZ_BIN:-}" ]]; then
	CGO_ENABLED=0 go build -o "$bin" ./cmd/cert-herder || die "build failed"
fi

key=ch_fuzz.$(openssl rand -hex 16)
docker network create --internal "$name" >/dev/null || die "no Docker network"
docker run -d --name "$name-server" --network "$name" --network-alias server --read-only --tmpfs /data:uid=65532 \
	-v "$bin:/cert-herder:ro" -e CERT_HERDER_DEV_MODE=true -e CERT_HERDER_AUTH_MODE=disabled \
	-e CERT_HERDER_MASTER_KEY="$("$bin" generate-master-key)" \
	-e CERT_HERDER_DATABASE_URL='file:/data/cert-herder.db?cache=shared&mode=rwc' \
	-e CERT_HERDER_API_BOOTSTRAP_JSON='[{"name":"fuzz","key":"'"$key"'","expires_at":"2099-01-01T00:00:00Z"}]' \
	gcr.io/distroless/static-debian13:nonroot /cert-herder >/dev/null || die "cannot start the server"

# The operations on one API key are left out: with them the run can revoke the key that it uses.
docker run --rm --name "$name-client" --network "$name" -v "$PWD/api/openapi.yaml:/openapi.yaml:ro" \
	--entrypoint sh "$schemathesis" -c '
	for i in $(seq 60); do
		python -c "import urllib.request; urllib.request.urlopen(\"http://server:8080/health\", timeout=2)" 2>/dev/null && break
		sleep 0.5
	done
	exec schemathesis run /openapi.yaml --url http://server:8080 -H "X-API-Key: $1" \
		--checks not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance \
		--exclude-path-regex "^/api/v1/credentials/\{id\}" --workers 4 --no-color' sh "$key"
status=$?

# A panic answers with an error that Schemathesis may never ask for again, so the log is searched too.
docker logs "$name-server" >"$work/log" 2>&1
if grep -E 'panic|"level":"ERROR"' "$work/log" | head -20 | cut -c1-600 | grep .; then
	status=1
fi
exit $status
