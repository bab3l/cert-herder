#!/usr/bin/env bash
set -euo pipefail
export CERT_HERDER_INTEGRATION=1
exec go test -tags=integration -count=1 -timeout=5m ./...
