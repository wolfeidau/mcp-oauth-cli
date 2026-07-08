.DEFAULT_GOAL := help

BINARY := mcp-oauth-cli
BIN := $(BINARY)
VERSION ?= 0.1.0
LDFLAGS := -X main.version=$(VERSION)

.PHONY: help build fmt lint test

help: ## Show this help.
	@awk 'BEGIN {FS = ":.*##"; printf "Usage:\n  make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*##/ {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the CLI binary.
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/$(BINARY)

fmt: ## Format Go files and organize imports.
	golangci-lint run --fix

lint: ## Run golangci-lint.
	golangci-lint run

test: ## Run tests.
	go test ./...
