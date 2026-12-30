#!/usr/bin/env bash
# End-to-end test: two replicas with PostgreSQL, a local ACME server (Pebble) and Vault. A certificate is
# imported with the command-line client, renewed, delivered and downloaded; then a replica is killed and
# Vault is lost.
#
# Needs Docker, OpenSSL, Python 3 and curl, and Go unless E2E_BIN names a directory with static builds of both
# programs, or E2E_IMAGE an image to test, with the programs in it. KEEP=1 leaves the containers running. Takes
# about a minute.
set -uo pipefail
cd "$(dirname "$0")/.." || exit

name=cert-herder-e2e-$$
work=$(mktemp -d "${E2E_TMP:-${TMPDIR:-/tmp}}/$name.XXXX")
chmod 755 "$work" # the containers run as another user
failures=0

cleanup() {
	[[ -n "${KEEP:-}" ]] && return
	docker rm -fv "$name"-{1,2,files,pebble,postgres,vault} >/dev/null 2>&1
	docker network rm "$name" >/dev/null 2>&1
	rm -rf "$work"
}
trap cleanup EXIT

die() { echo "$*" >&2; exit 1; }

# check NAME GOT WANT
check() {
	if [[ "$2" == "$3" ]]; then
		echo "ok   $1"
	else
		echo "FAIL $1: got '$2', want '$3'"
		failures=$((failures + 1))
	fi
}

# eventually NAME COMMAND WANT: waits up to a minute for the command to print WANT.
eventually() {
	local got
	for _ in {1..120}; do
		got=$(eval "$2" 2>/dev/null)
		[[ "$got" == "$3" ]] && break
		sleep 0.5
	done
	check "$1" "$got" "$3"
}

# wait_for COMMAND...
wait_for() {
	for _ in {1..120}; do
		"$@" >/dev/null 2>&1 && return
		sleep 0.5
	done
	die "gave up waiting for: $*"
}

# json EXPRESSION: evaluates a Python expression on the document d from standard input.
json() { python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

# api METHOD PATH [BODY]: asks either replica, with the key in $key.
api() {
	curl -s -X "$1" -H "X-API-Key: $key" -H 'Content-Type: application/json' ${3:+-d "$3"} \
		"${replicas[RANDOM % ${#replicas[@]}]}/api/v1$2"
}

vault() { docker exec -i "$name-vault" vault "$@"; }
in_vault() { vault kv get -field="$1" secret/certs/shop/app.test; }
start() { docker run -d --network "$name" --name "$name-$1" --network-alias "$1" "${@:2}" >/dev/null || die "cannot start $1"; }

# --- Programs and servers

bin=${E2E_BIN:-$work}
if [[ -n "${E2E_IMAGE:-}" ]]; then
	bin=$work
	docker create --name "$name-files" "$E2E_IMAGE" >/dev/null || die "no image $E2E_IMAGE"
	for program in cert-herder cert-herder-cli; do
		docker cp "$name-files:/usr/local/bin/$program" "$bin/" >/dev/null || die "no $program in the image"
	done
	docker rm -v "$name-files" >/dev/null
elif [[ -z "${E2E_BIN:-}" ]]; then
	CGO_ENABLED=0 go build -o "$bin/" ./cmd/cert-herder ./cmd/cert-herder-cli || die "build failed"
fi

docker network create "$name" >/dev/null || die "no Docker network"
start postgres -e POSTGRES_USER=ch -e POSTGRES_PASSWORD=ch -e POSTGRES_DB=ch postgres:16-alpine
start vault --cap-add IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID=root -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
	-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root hashicorp/vault:1.15.6
start pebble -e PEBBLE_VA_NOSLEEP=1 ghcr.io/letsencrypt/pebble:2.10.3 -config test/config/pebble-config.json
docker cp "$name-pebble:/test/certs/pebble.minica.pem" "$work/pebble.pem" >/dev/null || die "no CA certificate in the Pebble image"
chmod 644 "$work/pebble.pem"
wait_for docker exec "$name-postgres" pg_isready -h 127.0.0.1 -U ch
wait_for vault status

# The policy and role from docs/vault.md.
set_up_vault() {
	printf 'path "secret/data/certs/*" {\n capabilities = ["create", "read", "update"]\n}\n' | vault policy write cert-herder -
	vault auth enable -max-lease-ttl=2160h approle
	vault write auth/approle/role/cert-herder token_policies=cert-herder token_ttl=1h token_max_ttl=24h secret_id_ttl=2160h
}
set_up_vault >/dev/null
role_id=$(vault read -field=role_id auth/approle/role/cert-herder/role-id)
secret_id=$(vault write -f -field=secret_id auth/approle/role/cert-herder/secret-id)

admin_key=ch_e2e.$(openssl rand -hex 16)
master_key=$("$bin/cert-herder" generate-master-key)
key=$admin_key
server=(-v "$bin/cert-herder:/cert-herder:ro" gcr.io/distroless/static-debian13:nonroot /cert-herder)
[[ -n "${E2E_IMAGE:-}" ]] && server=("$E2E_IMAGE")
replicas=()
for i in 1 2; do
	# Pebble looks for the HTTP-01 answer at app.test:5002.
	start "$i" --network-alias app.test -p 127.0.0.1::5002 --read-only -u 65532:65532 \
		-v "$work/pebble.pem:/pebble.pem:ro" -e LEGO_CA_CERTIFICATES=/pebble.pem \
		-e CERT_HERDER_LISTEN=:5002 -e CERT_HERDER_DEV_MODE=true -e CERT_HERDER_AUTH_MODE=disabled \
		-e CERT_HERDER_MASTER_KEY="$master_key" -e CERT_HERDER_DB_DRIVER=postgres \
		-e CERT_HERDER_DATABASE_URL='postgres://ch:ch@postgres/ch?sslmode=disable' \
		-e CERT_HERDER_API_BOOTSTRAP_JSON='[{"name":"e2e","key":"'"$admin_key"'","expires_at":"2099-01-01T00:00:00Z"}]' \
		"${server[@]}"
	replicas+=("http://$(docker port "$name-$i" 5002/tcp | head -1)")
done
for r in "${replicas[@]}"; do wait_for curl -sf "$r/health"; done

# --- Settings

issuer=$(api POST /issuers '{"name":"pebble","type":"acme","config":{"directory_url":"https://pebble:14000/dir"}}' | json 'd["id"]')
profile=$(api POST /profiles '{"name":"web","usage":"server","key_type":"ec384","name_patterns":["*.test"]}' | json 'd["id"]')
consumer=$(api POST /consumers '{"name":"shop","name_patterns":["app.test"],"profile_ids":["'"$profile"'"],"issuer_ids":["'"$issuer"'"]}' | json 'd["id"]')
destination=$(api POST /destinations '{"name":"vault","type":"vault_kv","config":{"address":"http://vault:8200","mount":"secret",
	"path_template":"certs/{consumer}/{name}","auth":{"method":"approle","role_id":"'"$role_id"'"}},"secrets":{"secret_id":"'"$secret_id"'"}}' | json 'd["id"]')

# --- Import from a directory with a PFX file

pfx_password=hunter22
mkdir -p "$work/legacy/app"
{
	openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.crt" -days 3650 -subj "/O=Old CA/CN=Old CA"
	openssl req -newkey rsa:2048 -nodes -keyout "$work/old.key" -out "$work/old.csr" -subj /CN=app.test
	echo 'subjectAltName=DNS:app.test' >"$work/ext"
	openssl x509 -req -in "$work/old.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 300 -extfile "$work/ext" -out "$work/old.crt"
	openssl pkcs12 -export -inkey "$work/old.key" -in "$work/old.crt" -certfile "$work/ca.crt" -passout "pass:$pfx_password" -out "$work/legacy/app/site.pfx"
} >/dev/null 2>&1
echo hello >"$work/legacy/app/README"
echo "$pfx_password" >"$work/password"
(umask 077 && echo "$admin_key" >"$work/api-key")
import() {
	CERT_HERDER_URL=${replicas[0]} CERT_HERDER_API_KEY_FILE=$work/api-key "$bin/cert-herder-cli" import --dir "$work/legacy" \
		--password-file "$work/password" --consumer shop --profile web --destination vault "$@" >"$work/import.log" 2>&1
}

import --dry-run; check "dry run succeeds" $? 0
check "dry run stores nothing" "$(api GET /certificates | json 'len(d)')" 0
import --yes; check "import succeeds" $? 0
cert=$(api GET /certificates | json 'd[0]["id"]') || { cat "$work/import.log"; die "nothing was imported"; }
fingerprint=$(openssl x509 -in "$work/old.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr '[:upper:]' '[:lower:]')
eventually "imported certificate is in Vault" "in_vault fingerprint" "$fingerprint"
check "imported key is marked as exposed" "$(api GET "/certificates/$cert" | json 'd["key_exposed"]')" True
import --yes; check "second import succeeds" $? 0
check "second import adds nothing" "$(api GET "/certificates/$cert/versions" | json 'len(d)')" 1

# --- Renewal and delivery

api PATCH "/certificates/$cert" '{"provider_kind":"acme","issuer_id":"'"$issuer"'","challenge_type":"http-01","renewal_enabled":true}' >/dev/null
job=$(api POST "/certificates/$cert/renew" | json 'd["id"]')
eventually "renewed through the issuer" "api GET /jobs/$job | json 'd[\"state\"]'" succeeded
fingerprint=$(api GET "/certificates/$cert/versions/current" | json 'd["fingerprint"]')
eventually "renewed certificate is in Vault" "in_vault fingerprint" "$fingerprint"
eventually "shown as delivered" "api GET /certificates/$cert | json 'd[\"delivery_state\"]'" delivered
check "no longer marked as exposed" "$(api GET "/certificates/$cert" | json 'd.get("key_exposed")')" False
public_key=$(in_vault certificate | openssl x509 -noout -pubkey)
check "key in Vault belongs to the certificate" "$(in_vault private_key | openssl pkey -pubout)" "$public_key"
check "key type is the profile's" "$(in_vault private_key | openssl pkey -noout -text | grep -c secp384r1)" 1

key=$(api POST /credentials '{"name":"agent","role":"consumer","consumer_id":"'"$consumer"'","expires_at":"2099-01-01T00:00:00Z"}' | json 'd["key"]')
check "consumer downloads the same key" "$(api GET "/certificates/$cert/versions/current/private-key" | openssl pkey -pubout)" "$public_key"
check "consumer may not import" "$(api POST /certificates/import '{"files":[]}' | grep -c forbidden)" 1
key=$admin_key

# --- Client certificate from the built-in CA, for mutual TLS

ca=$(api POST /issuers '{"name":"clients","type":"builtin","config":{"crl_base_url":"'"${replicas[0]}"'"}}' | json 'd["id"]')
api POST "/issuers/$ca/authorities" '{"method":"generate","subject":{"common_name":"Clients CA"},"permitted_dns_names":["checks.test"],"activate":true}' >"$work/ca.json"
check "CA is made without showing a key" "$(grep -c 'PRIVATE KEY' "$work/ca.json")" 0
client_profile=$(api POST /profiles '{"name":"checks","usage":"client","key_type":"ec256","lifetime_seconds":7776000,"name_patterns":["*.checks.test"]}' | json 'd["id"]')
client=$(api POST /certificates '{"name":"icinga","domains":["icinga.checks.test"],"issuer_id":"'"$ca"'","profile_id":"'"$client_profile"'"}' | json 'd["id"]')
job=$(api POST "/certificates/$client/issue" | json 'd["id"]')
eventually "client certificate is signed" "api GET /jobs/$job | json 'd[\"state\"]'" succeeded
api GET "/issuers/$ca/trust-bundle" >"$work/trust.pem"
api GET "/certificates/$client/versions/current/bundle.pem?key=true" >"$work/client.pem"
check "it is valid for clients only" "$(openssl verify -CAfile "$work/trust.pem" -untrusted "$work/client.pem" -purpose sslclient "$work/client.pem" >/dev/null 2>&1; echo $?
	openssl verify -CAfile "$work/trust.pem" -untrusted "$work/client.pem" -purpose sslserver "$work/client.pem" >/dev/null 2>&1 && echo server)" 0

# crls: fetches the CRLs that the certificates in the bundle name.
crls() {
	local url
	openssl storeutl -noout -text -certs "$work/client.pem" 2>/dev/null | grep -oE 'URI:http[^ ]+' | cut -c5- | sort -u | while read -r url; do
		curl -sf "$url" | openssl crl -inform DER
	done >"$work/crls.pem"
}
revoked() {
	crls
	openssl verify -CAfile "$work/trust.pem" -untrusted "$work/client.pem" -CRLfile "$work/crls.pem" -crl_check_all "$work/client.pem" 2>&1 |
		grep -oE 'certificate revoked|: OK|unable to get certificate CRL'
}
check "not revoked" "$(revoked)" ": OK"
api POST "/certificates/$client/versions/current/revoke" '{"reason":"key_compromise"}' >/dev/null
eventually "revoked in the CRL" revoked "certificate revoked"
check "a revoked certificate is not renewed" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-API-Key: $admin_key" "${replicas[0]}/api/v1/certificates/$client/renew")" 400

# --- A replica is killed and Vault is lost

docker kill "$name-1" >/dev/null
docker stop "$name-vault" >/dev/null
replicas=("${replicas[1]}")
job=$(api POST "/certificates/$cert/renew" | json 'd["id"]')
eventually "renewed by the other replica" "api GET /jobs/$job | json 'd[\"state\"]'" succeeded
eventually "shown as not delivered" "api GET /certificates/$cert | json 'd[\"delivery_state\"]'" pending
fingerprint=$(api GET "/certificates/$cert/versions/current" | json 'd["fingerprint"]')

docker start "$name-vault" >/dev/null
wait_for vault status
set_up_vault >/dev/null # a development server forgets everything
vault write auth/approle/role/cert-herder/role-id role_id="$role_id" >/dev/null
new_secret_id=$(vault write -f -field=secret_id auth/approle/role/cert-herder/secret-id)
api PATCH "/destinations/$destination" '{"secrets":{"secret_id":"'"$new_secret_id"'"}}' >/dev/null
eventually "delivered to the new Vault" "in_vault fingerprint" "$fingerprint"
vault kv delete secret/certs/shop/app.test >/dev/null
api POST "/certificates/$cert/deliver" >/dev/null
eventually "deleted entry is written again on request" "in_vault fingerprint" "$fingerprint"

# --- Secrets and shutdown

secrets="PRIVATE KEY|$pfx_password|$secret_id|$new_secret_id|$admin_key|$master_key"
for i in 1 2; do docker logs "$name-$i"; done >"$work/log" 2>&1
check "log was written" "$(grep -c 'job done' "$work/log" | sed 's/^[1-9].*/some/')" some
check "no secrets in the log" "$(grep -cE "$secrets" "$work/log")" 0
docker exec "$name-postgres" pg_dump -U ch ch >"$work/dump"
check "database was dumped" "$(grep -c 'enc:v1:' "$work/dump" | sed 's/^[1-9].*/some/')" some
check "no secrets in the database" "$(grep -cE "$secrets" "$work/dump")" 0
docker stop -t 60 "$name-2" >/dev/null
check "stops cleanly" "$(docker inspect -f '{{.State.ExitCode}}' "$name-2")" 0

if ((failures)); then
	echo "--- last messages"
	grep -E '^\{' "$work/log" | tail -40 | cut -c1-600
fi
echo "$failures failed"
exit $((failures > 0))
