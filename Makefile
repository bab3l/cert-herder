.PHONY: help setup-dev fmt vet lint gosec test test-integration openapi-check compose-up compose-down integration-up integration-down integration-test e2e hooks-help templ

help:
	@echo "cert-herder Makefile"
	@echo "  make templ             - regenerate internal/web HTML from .templ (commit *_templ.go)"
	@echo "  make setup-dev         - Python .venv + pre-commit install (commit + push hooks)"
	@echo "  make test              - unit tests (race); does NOT use -tags=integration"
	@echo "  make test-integration  - alias for integration-test (-tags=integration)"
	@echo "  make e2e               - whole service with PostgreSQL, Pebble and Vault in Docker (about a minute)"
	@echo "  make openapi-check     - validate api/openapi.yaml and match /api/v1 Chi routes"
	@echo "  make compose-up        - docker compose: app + Postgres + Redis (docker-compose.yml)"
	@echo "  make compose-down      - tear down compose stack + volumes"
	@echo "  make integration-up    - docker compose integration stack"
	@echo "  make integration-down  - tear down stack"
	@echo "  make integration-test  - integration tests (after integration-up; loads .env; sets CERT_HERDER_INTEGRATION; defaults DATABASE_URL for compose Postgres)"
	@echo "  make lint              - golangci-lint"
	@echo "  make hooks-help        - show pre-commit / Go tool hints"

setup-dev:
ifeq ($(OS),Windows_NT)
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup-dev.ps1
else
	bash scripts/setup-dev.sh
endif

templ:
	go run github.com/a-h/templ/cmd/templ@$$(go list -m -f '{{.Version}}' github.com/a-h/templ) generate ./internal/web
	go run golang.org/x/tools/cmd/goimports@v0.31.0 -local github.com/cert-herder/cert-herder -w ./internal/web

fmt:
	go fmt ./...

goimports:
	go run golang.org/x/tools/cmd/goimports@latest -local github.com/cert-herder/cert-herder -w .

vet:
	go vet ./...

lint:
	golangci-lint run ./...

gosec:
	gosec -exclude-dir=internal/integrationtests -exclude-dir=internal/store/sql/sqlcgen -tests=false ./...

test:
	go test ./... -race -count=1

e2e:
	bash scripts/e2e.sh

openapi-check:
	go test ./internal/openapi/... -count=1

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down -v

integration-up:
	docker compose -f docker-compose.integration.yml up -d

integration-down:
	docker compose -f docker-compose.integration.yml down -v

integration-test:
ifeq ($(OS),Windows_NT)
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/integration-test.ps1
else
	bash scripts/integration-test.sh
endif

test-integration: integration-test

hooks-help:
	@echo "Requires a git repo (.git). If none: git init"
	@echo "Python venv: make setup-dev   (or scripts/setup-dev.ps1 / setup-dev.sh)"
	@echo "Go tools on PATH: golangci-lint, gosec, goimports (see .pre-commit-config.yaml)"
	@echo "Manual: .venv/Scripts/pre-commit run --all-files   (Windows)"
	@echo "        .venv/bin/pre-commit run --all-files       (Unix)"
