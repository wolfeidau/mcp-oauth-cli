.DEFAULT_GOAL := help

BINARY := mcp-oauth-cli
BIN := $(BINARY)
VERSION ?= dev
LDFLAGS := -X main.version=$(VERSION)

.PHONY: help build fmt lint tidy test

help: ## Show this help.
	@awk 'BEGIN {FS = ":.*##"; printf "Usage:\n  make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*##/ {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the CLI binary.
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/$(BINARY)

fmt: ## Format Go files and organize imports.
	golangci-lint fmt

lint: ## Run golangci-lint and shellcheck.
	golangci-lint run --timeout 3m
	shellcheck install.sh .buildkite/plugins/*/hooks/*

tidy: ## Check that go.mod and go.sum are tidy.
	go mod tidy -diff

test: ## Run tests with race detector.
	go test -race -count=1 ./...
