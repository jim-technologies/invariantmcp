.DEFAULT_GOAL := help

# Prevent implicit remakes before validation can run.
.SUFFIXES:
Makefile: ;
.PHONY: validate audit generate verify-generate descriptor serve-mcp serve-cli test clean lint public-surface fmt build help help-all

generate: ## Regenerate protobuf code and descriptor.binpb from proto/
	cd proto && buf build -o ../descriptor.binpb
	cd proto && buf generate ../descriptor.binpb

descriptor: ## Rebuild descriptor.binpb only (no code generation)
	cd proto && buf build -o ../descriptor.binpb

.PHONY: validate-everyday validate-full
validate: ## Run the everyday gate.
	$(MAKE) check-everyday-gate
	$(MAKE) validate-everyday

# Dry-run safety applies across this Makefile and its inspected includes.
# Use recursive Make only as a standalone gate command, propagate recipe errors
# without - or + prefixes, and avoid side-effecting Make functions such as shell.
.PHONY: check-everyday-gate
check-everyday-gate: ## Check validation direction and run the guard self-test.
	@scripts/check-everyday-gate "$(MAKE_COMMAND)"
	@scripts/check-everyday-gate-test "$(MAKE_COMMAND)"

validate-everyday: lint test-cached verify-generate

.PHONY: test-cached release-check release
validate-full: check-everyday-gate lint test verify-generate ## Run the offline gate with uncached Go tests.

release-check: validate-full

release: ## Create and push the annotated vVERSION tag after the release guards.
	$(MAKE) release-check
	scripts/release.sh

audit: ## Check public surface, module integrity, vulnerabilities and secrets
	scripts/audit

verify-generate: ## Verify bindings and runtime descriptor match the authored proto
	scripts/verify-generate

lint: public-surface ## Public-surface guard, buf lint, go vet
	cd proto && buf lint
	go vet ./...

# Guard the public surface: tracked content, tracked paths, and the commit
# messages a push would publish. Exceptions live in .public-surface-allow.
public-surface: ## Public-surface guard and its self-test
	scripts/public-surface-check
	scripts/public-surface-check-test

fmt: ## Autofix formatting (buf format + gofmt)
	cd proto && buf format -w
	gofmt -w .

build: ## Build the invariantmcp binary
	go build -o invariantmcp .

serve-mcp: ## Run the MCP server (stdio)
	go run .

serve-cli: ## Run the CLI entrypoint (go run . --cli)
	go run . --cli

test: ## Unit tests (go test, uncached)
	go test -v -count=1 ./...

test-cached:
	go test -v ./...

clean: ## Remove built binary, descriptor.binpb, and mcpconfig/
	rm -f descriptor.binpb invariantmcp
	rm -rf mcpconfig/

help: ## One-screen help (make help-all for every target)
	@echo "Daily:"
	@echo "  make fmt        autofix formatting (buf format + gofmt)"
	@echo "  make test       unit tests"
	@echo "  make validate   the everyday offline gate (lint + test)"
	@echo "  make generate   regenerate protobuf code + descriptor.binpb"
	@echo "  make serve-mcp  run the MCP server (stdio)"
	@echo ""
	@echo "Everything else: make help-all"

help-all: ## Every target with its description
	@grep -hE '^[a-zA-Z0-9_-]+:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/'

.PHONY: pin-everyday-gate
pin-everyday-gate: ## Refresh reviewed CI and validation pins.
	@scripts/check-everyday-gate --pin "$(MAKE_COMMAND)"
