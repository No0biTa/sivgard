.DEFAULT_GOAL := help

.PHONY: help up down ps logs migrate smoke test e2e bench gen-secrets

help: ## Show available Sivgard commands
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

up: ## Build and start all Sivgard containers
	@./scripts/dev.sh up

down: ## Stop and remove Sivgard containers
	@./scripts/dev.sh down

ps: ## Show container status
	@./scripts/dev.sh ps

logs: ## Follow container logs
	@./scripts/dev.sh logs

migrate: ## Apply PostgreSQL migrations and dev seed data
	@./scripts/dev.sh migrate

smoke: ## Run live health and guardrail smoke checks
	@./scripts/dev.sh smoke

test: ## Run Go, Python mock-provider, and OPA Rego unit tests
	@./scripts/dev.sh test

e2e: ## Run live E2E acceptance and security regression tests
	@./scripts/dev.sh e2e

bench: ## Run performance benchmarks and regenerate SVG charts
	@./scripts/dev.sh bench

gen-secrets: ## Generate cryptographically random secrets in .env
	@./scripts/dev.sh gen-secrets
