.PHONY: help setup-dev fmt vet lint gosec test test-integration integration-up integration-down integration-test hooks-help

help:
	@echo "cert-herder Makefile"
	@echo "  make setup-dev         - Python .venv + pre-commit install (commit + push hooks)"
	@echo "  make test              - unit tests (race)"
	@echo "  make integration-up    - docker compose integration stack"
	@echo "  make integration-down  - tear down stack"
	@echo "  make integration-test  - integration tests (after integration-up; sets CERT_HERDER_INTEGRATION)"
	@echo "  make lint              - golangci-lint"
	@echo "  make hooks-help        - show pre-commit / Go tool hints"

setup-dev:
ifeq ($(OS),Windows_NT)
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup-dev.ps1
else
	bash scripts/setup-dev.sh
endif

fmt:
	go fmt ./...

goimports:
	go run golang.org/x/tools/cmd/goimports@latest -local github.com/cert-herder/cert-herder -w .

vet:
	go vet ./...

lint:
	golangci-lint run ./...

gosec:
	gosec -exclude-dir=internal/integrationtests -tests=false ./...

test:
	go test ./... -race -count=1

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

hooks-help:
	@echo "Requires a git repo (.git). If none: git init"
	@echo "Python venv: make setup-dev   (or scripts/setup-dev.ps1 / setup-dev.sh)"
	@echo "Go tools on PATH: golangci-lint, gosec, goimports (see .pre-commit-config.yaml)"
	@echo "Manual: .venv/Scripts/pre-commit run --all-files   (Windows)"
	@echo "        .venv/bin/pre-commit run --all-files       (Unix)"
