#!/usr/bin/env bash
set -euo pipefail
if [[ -f .env ]]; then
	set -a
	# shellcheck disable=SC1091
	source .env
	set +a
fi
export CERT_HERDER_INTEGRATION=1
# Defaults for docker-compose.integration.yml services (override via .env or shell).
export CERT_HERDER_SESSION_REDIS_ADDR="${CERT_HERDER_SESSION_REDIS_ADDR:-127.0.0.1:6379}"
exec go test -tags=integration -count=1 -timeout=15m ./...
