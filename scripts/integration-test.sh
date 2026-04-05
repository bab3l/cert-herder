#!/usr/bin/env bash
set -euo pipefail
if [[ -f .env ]]; then
	set -a
	# shellcheck disable=SC1091
	source .env
	set +a
fi

# Friendly aliases if .env uses shorter names
if [[ -z "${CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID:-}" ]]; then
	if [[ -n "${CERT_HERDER_INTEGRATION_ZONE_ID:-}" ]]; then
		export CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID="${CERT_HERDER_INTEGRATION_ZONE_ID}"
	elif [[ -n "${R53_HOSTED_ZONE_ID:-}" ]]; then
		export CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID="${R53_HOSTED_ZONE_ID}"
	elif [[ -n "${ZONE_ID:-}" ]]; then
		export CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID="${ZONE_ID}"
	fi
fi
if [[ -z "${CERT_HERDER_INTEGRATION_LE_DOMAIN:-}" && -n "${LE_DOMAIN:-}" ]]; then
	export CERT_HERDER_INTEGRATION_LE_DOMAIN="${LE_DOMAIN}"
fi

export CERT_HERDER_INTEGRATION=1
# Defaults for docker-compose.integration.yml services (override via .env or shell).
export CERT_HERDER_SESSION_REDIS_ADDR="${CERT_HERDER_SESSION_REDIS_ADDR:-127.0.0.1:6379}"
export CERT_HERDER_DATABASE_URL="${CERT_HERDER_DATABASE_URL:-postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable}"

# Usage: ./scripts/integration-test.sh [extra go test args...]
# Example: ./scripts/integration-test.sh ./internal/integrationtests/ -run TestIntegration_ACMEService -v
if [[ $# -eq 0 ]]; then
	set -- ./...
fi
exec go test -tags=integration -count=1 -timeout=35m "$@"
