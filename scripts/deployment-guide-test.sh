#!/usr/bin/env bash
# Follows docs/deployment.md and the provider's getting-started guide: runs the blocks marked "<!-- run: name -->"
# on a throwaway Compose project, with Pebble in place of a public CA and a local Vault. Then it backs up, practises a
# restore and restores, and fails if anything differs.
#
# Differences from the guides: the names are example.test, Caddy uses its own CA ("tls internal"), only random local
# ports are published, paths below /var/backups are in a temporary directory, chown and chmod run in a container
# instead of as root, and the clients, Vault and Terraform run in containers on the proxy's network.
#
# Needs Docker with Compose, Terraform 1.11 or later, openssl, python3 and the provider's repository (GUIDE names its
# guide). IMAGE names an image to test; without it one is built. KEEP=1 leaves everything running. Takes a few minutes.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
guide=$repo/docs/deployment.md
tf_guide=${GUIDE:-$repo/../terraform-provider-certherder/templates/guides/getting-started.md}
[[ -f $tf_guide ]] || { echo "no guide at $tf_guide; set GUIDE" >&2; exit 1; }

name=${NAME:-cert-herder-guide-$$}
image=${IMAGE:-$name-image}
work=$(mktemp -d "${TMPDIR:-/tmp}/$name.XXXX")
subnet=${SUBNET:-172.30.84}
client_ip=$subnet.200
cli_ip=$subnet.201
host=certs.example.test

export COMPOSE_PROJECT_NAME=$name COMPOSE_FILE=compose.yaml:$work/override.yaml BACKUP_DIR=$work/backups

cleanup() {
	status=$?
	if [[ $status != 0 ]]; then
		command docker logs --tail 30 "$name-cert-herder-1" >&2 || true
		echo "FAILED" >&2
	fi
	[[ -n "${KEEP:-}" ]] && return
	command docker rm -fv "$name"-{client,vault,pebble,restore} >/dev/null 2>&1 || true
	(cd "$work/opt" 2>/dev/null && command docker compose down -v >/dev/null 2>&1) || true
	[[ -n "${IMAGE:-}" ]] || command docker rmi "$image" >/dev/null 2>&1 || true
	command docker run --rm -v "$work:/w" alpine:3 find /w -mindepth 1 -delete >/dev/null 2>&1 || true
	rmdir "$work" || true
}
trap cleanup EXIT

# block FILE NAME: the shell block after "<!-- run: NAME -->", with the names of this test.
block() {
	python3 -I -c '
import re, sys
found = re.search(r"<!-- run: %s -->\n```sh\n(.*?)```" % re.escape(sys.argv[2]), open(sys.argv[1]).read(), re.S)
print(found.group(1) if found else "echo there is no block %s; exit 1" % sys.argv[2])
' "$1" "$2" | sed -e "s|certs\.example\.com|$host|g" -e "s|restore-test|$name-restore|g" \
		-e "s|/var/backups/cert-herder|$work/backups|g" -e "s|ghcr\.io/bab3l/cert-herder:0\.4\.1|$image|g" -e 's|sudo ||g'
}
# run FILE NAME
run() {
	echo "--- $2"
	local script
	script=$(block "$1" "$2")
	eval "$script"
}

wait_for() {
	for _ in {1..120}; do
		"$@" >/dev/null 2>&1 && return
		sleep 1
	done
	echo "gave up waiting for: $*" >&2
	return 1
}
check() {
	[[ "$2" == "$3" ]] || { echo "FAIL $1: got '$2', want '$3'" >&2; exit 1; }
	echo "ok   $1"
}
some() { if [[ $1 -gt 0 ]]; then echo some; else echo none; fi; }

# As root on the server.
chown() { command docker run --rm -v "$PWD:/w" -w /w alpine:3 chown "$@"; }
chmod() { command docker run --rm -v "$PWD:/w" -w /w alpine:3 chmod "$@"; }

[[ -n "${IMAGE:-}" ]] || docker build -q --build-arg VERSION=0.4.1 -t "$image" . >/dev/null

mkdir -p "$work/opt/legacy-certs" "$work/tf" "$work/vault"
cp -r deploy/compose/. "$work/opt/"
rm -rf "$work/opt/.env" "$work/opt/secrets"
printf 'services:\n  caddy:\n    networks:\n      front:\n        aliases: [%s, www.example.test]\n' "$host" >"$work/override.yaml"
cd "$work/opt"

# --- Step 2: settings

cp .env.example .env
sed -i -e "s|^CERT_HERDER_IMAGE=.*|CERT_HERDER_IMAGE=$image|" -e "s|^CERT_HERDER_HOST=.*|CERT_HERDER_HOST=$host|" \
	-e "s|^ALLOWED_NETWORKS=.*|ALLOWED_NETWORKS=\"$client_ip/32 $cli_ip/32\"|" -e 's|^PROXY_TLS=.*|PROXY_TLS="tls internal"|' .env
printf '%s\n' "FRONT_SUBNET=$subnet.0/24" HTTP_BIND=127.0.0.1: HTTPS_BIND=127.0.0.1: METRICS_BIND=127.0.0.1: \
	LEGO_CA_CERTIFICATES=/etc/cert-herder/acme-ca.pem LEGO_CA_SYSTEM_CERT_POOL=true >>.env
docker compose config --quiet
docker create --name "$name-pebble" ghcr.io/letsencrypt/pebble:2.10.3 -config /pebble.json >/dev/null
docker cp "$name-pebble:/test/certs/pebble.minica.pem" config/acme-ca.pem
command chmod 644 config/acme-ca.pem

# --- Steps 3 and 4

admin_password=$(openssl rand -hex 12) # typed when the block asks
run "$guide" secrets <<<"$admin_password"
run "$guide" start

# --- Stand-ins for what a real setup has already: a CA, Vault, and the administrator's machine

printf '%s\n' '{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",' \
	'"certificate": "test/certs/localhost/cert.pem", "privateKey": "test/certs/localhost/key.pem", "httpPort": 80,' \
	'"tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": false}}' >"$work/pebble.json"
docker cp "$work/pebble.json" "$name-pebble:/pebble.json"
docker network connect --alias pebble "${name}_front" "$name-pebble"
docker start "$name-pebble" >/dev/null

vault_token=$(openssl rand -hex 16)
command chmod 777 "$work/vault" # Vault writes its CA there as another user
docker run -d --name "$name-vault" --network "${name}_front" --network-alias vault.example.test --cap-add IPC_LOCK \
	-v "$work/vault:/certs" -e VAULT_TOKEN="$vault_token" -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/certs/vault-ca.pem \
	hashicorp/vault:1.20 server -dev -dev-tls -dev-tls-cert-dir=/certs -dev-tls-san=vault.example.test \
	-dev-root-token-id="$vault_token" -dev-listen-address=0.0.0.0:8200 >/dev/null
vault() { docker exec -i "$name-vault" vault "$@"; }
wait_for vault status

docker run -d --name "$name-client" --network "${name}_front" --ip "$client_ip" -u "$(id -u):$(id -g)" -e HOME=/tmp \
	-e CHECKPOINT_DISABLE=1 -v "$(readlink -f "$(command -v terraform)"):/usr/local/bin/terraform:ro" -v "$work:/work" -w /work/tf \
	golang:1.27 sleep infinity >/dev/null
client() { docker exec -i "$name-client" "$@"; }

run "$guide" caddy-ca
command chmod 644 root.crt
cp root.crt "$work/tf/"
https() { client curl -sS --cacert /work/tf/root.crt "$@"; }
code() { https -o /dev/null -w '%{http_code}' "$@"; }
stranger() { docker run --rm --network "${name}_front" curlimages/curl:8.17.0 -sk -o /dev/null -w '%{http_code}' "$@"; }
wait_for https -f "https://$host/health"
run "$guide" check

check "an allowed machine reaches the service" "$(code "https://$host/health")" 204
check "others do not reach the login page" "$(stranger "https://$host/web/login")" 403
check "others do not reach the API" "$(stranger "https://$host/api/v1/version")" 403
check "others reach ACME answers over HTTPS" "$(stranger "https://$host/.well-known/acme-challenge/test")" 404
check "others reach ACME answers over HTTP" "$(stranger "http://www.example.test/.well-known/acme-challenge/test")" 404
check "ACME answers come from cert-herder" "$(some "$(docker compose logs cert-herder | grep -c acme-challenge)")" some
check "nothing else is served over HTTP" "$(client curl -s -o /dev/null -w '%{http_code}' http://www.example.test/web/login)" 404
check "metrics are not behind the proxy" "$(code "https://$host/metrics")" 404
check "metrics are on the local port" "$(some "$(curl -sf "http://$(docker compose port cert-herder 9090)/metrics" | grep -c '^cert_herder_')")" some
check "limits of cert-herder" "$(docker inspect -f '{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.RestartPolicy.Name}}' "$name-cert-herder-1")" "1000000000 268435456 unless-stopped"
check "development mode is off" "$(some "$(docker compose logs cert-herder | grep -c 'DEVELOPMENT MODE' || true)")" none
db_password=$(docker run --rm -v "$PWD/secrets:/s:ro" alpine:3 cat /s/postgres-password)
check "no database password in the environment" "$(some "$(docker inspect -f '{{json .Config.Env}}' "$name-cert-herder-1" | grep -c "$db_password" || true)")" none

# --- Step 5: the first API key, in the web interface

https -c /tmp/jar -o /dev/null -H "Origin: https://$host" --data-urlencode username=admin --data-urlencode "password=$admin_password" "https://$host/web/login"
page=$(https -b /tmp/jar -H "Origin: https://$host" --data-urlencode name=terraform --data-urlencode role=admin \
	--data-urlencode "expires_at=$(date -u -d '+1 year' +%Y-%m-%dT%H:%M)" "https://$host/web/api-keys")
CERT_HERDER_API_KEY=$(grep -oE 'ch_[0-9a-f]+\.[A-Za-z0-9_-]{43}' <<<"$page" | head -1) || { echo "no API key on the page" >&2; exit 1; }
export CERT_HERDER_API_KEY
check "the key works" "$(code -H "X-API-Key: $CERT_HERDER_API_KEY" "https://$host/api/v1/version")" 200

# --- The provider's guide: Vault, Terraform, certificates

awk '/^```terraform$/ {on = 1; next} /^```/ {on = 0} on' "$tf_guide" >"$work/tf/main.tf"
cp "$work/vault/vault-ca.pem" "$work/tf/"
export TF_VAR_cert_herder_url=https://$host TF_VAR_vault_address=https://vault.example.test:8200 TF_VAR_vault_ca_file=vault-ca.pem \
	TF_VAR_acme_email=ops@example.test TF_VAR_public_name=www.example.test TF_VAR_acme_directory=https://pebble:14000/dir
terraform() {
	local extra=()
	[[ $1 == apply ]] && extra=(-auto-approve -input=false)
	docker exec -e CERT_HERDER_API_KEY -e CERT_HERDER_CA_PEM="$(cat "$work/tf/root.crt")" -e TF_VAR_cert_herder_url -e TF_VAR_vault_address \
		-e TF_VAR_vault_ca_file -e TF_VAR_vault_role_id -e TF_VAR_vault_secret_id -e TF_VAR_acme_email -e TF_VAR_public_name \
		-e TF_VAR_acme_directory "$name-client" terraform "$@" "${extra[@]}"
}
run "$tf_guide" vault
run "$tf_guide" vault-ids
run "$tf_guide" apply

api() { https -f -H "X-API-Key: $CERT_HERDER_API_KEY" "https://$host/api/v1$1"; }
json() { python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
delivered() { [[ $(api /certificates | json '" ".join(c.get("delivery_state", "") for c in d)') == "delivered delivered" ]]; }
wait_for delivered
run "$tf_guide" result
in_vault() { vault kv get -field="$2" "secret/certs/$1"; }
check "the public certificate is from the ACME CA" "$(some "$(in_vault www certificate | openssl x509 -noout -issuer | grep -c Pebble)")" some
check "the internal certificate is from the own CA" "$(some "$(in_vault internal certificate | openssl x509 -noout -issuer | grep -c 'Example Issuing CA')")" some

# --- Step 7: backup

from_server() { https -f -H "X-API-Key: $CERT_HERDER_API_KEY" "https://$host$1"; }
from_restore() { docker run --rm --network "${name}_db" curlimages/curl:8.17.0 -sSf -H "X-API-Key: $CERT_HERDER_API_KEY" "http://$name-restore:8080$1"; }
# state GET: the certificates, their current versions and their private keys, as the API answers.
state() {
	local list id
	list=$("$1" /api/v1/certificates)
	python3 -I -c 'import json, sys
for c in sorted(json.load(sys.stdin), key=lambda c: c["name"]): print(c["id"], c["name"], ",".join(c["domains"]), c["status"])' <<<"$list"
	for id in $(json '" ".join(sorted(c["id"] for c in d))' <<<"$list"); do
		"$1" "/api/v1/certificates/$id/versions/current" | json 'd["fingerprint"]'
		"$1" "/api/v1/certificates/$id/versions/current/private-key" | openssl pkey -pubout
	done
}
state from_server >"$work/before"
check "there are two certificates with keys" "$(grep -c 'BEGIN PUBLIC KEY' "$work/before")" 2
master_key=$(docker run --rm -v "$PWD/secrets:/s:ro" alpine:3 cat /s/master.key)
run "$guide" backup
check "there is one dump" "$(find "$work/backups" -name 'cert-herder-*.dump' | wc -l)" 1

# --- Step 8: the practised restore, and that a wrong master key is noticed

run "$guide" practise-key <<<"$(docker run --rm "$image" generate-master-key)"
run "$guide" practise
wrong() { docker logs "$name-restore" 2>&1 | grep -q 'master key does not match'; }
wait_for wrong
echo "ok   a wrong master key is refused"
docker rm -fv "$name-restore" >/dev/null
docker compose exec -T postgres dropdb -U certherder restoretest
rm -f restore.key

run "$guide" practise-key <<<"$master_key"
run "$guide" practise
listening() { docker logs "$name-restore" 2>&1 | grep -q '"msg":"listening"'; }
wait_for listening
wait_for from_restore /health
run "$guide" practise-check >/dev/null
state from_restore >"$work/practised"
diff "$work/before" "$work/practised"
echo "ok   the practised restore has the same certificates and keys"
run "$guide" practise-end

# --- Restore for real, after something was lost

id=$(api /certificates | json '[c["id"] for c in d if c["name"] == "internal"][0]')
check "a certificate is deleted" "$(code -X DELETE -H "X-API-Key: $CERT_HERDER_API_KEY" "https://$host/api/v1/certificates/$id")" 204
run "$guide" restore
wait_for https -f "https://$host/health"
state from_server >"$work/after"
diff "$work/before" "$work/after"
echo "ok   the restore has the same certificates and keys"
run "$tf_guide" result

# --- The command-line client

openssl req -x509 -newkey rsa:2048 -nodes -keyout legacy-certs/old.key -out legacy-certs/old.crt -days 100 \
	-subj /CN=old.example.test -addext subjectAltName=DNS:old.example.test 2>/dev/null
command chmod 644 legacy-certs/old.*
# The client runs on the proxy's network and trusts Caddy's CA, as the guide says for an own CA.
docker() {
	if [[ $1 == run && $* == *cert-herder-cli* ]]; then
		command docker run --network "${name}_front" --ip "$cli_ip" -v "$PWD/root.crt:/root.crt:ro" -e SSL_CERT_FILE=/root.crt "${@:2}"
	else
		command docker "$@"
	fi
}
run "$guide" cli >"$work/cli"
cat "$work/cli"
check "the client found the certificate" "$(some "$(grep -c 'old.example.test' "$work/cli")")" some

echo "PASSED"
