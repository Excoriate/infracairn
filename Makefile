SHELL := /bin/sh
.DEFAULT_GOAL := help

GO ?= go
PYTHON ?= python3
NPM ?= npm
DEMO_PORT ?= 0
export GOTOOLCHAIN := go1.26.12

.PHONY: help setup build build-go check go-check web-check web-test web-live-test browser integration integration-linux verify verify-storage dev demo demo-check agent-check

help:
	@printf '%s\n' \
	  'InfraCairn contributor commands' '' \
	  '  make setup           Resolve the pinned Go and Web dependencies' \
	  '  make check           Check Go formatting, vet, tests and Web types' \
	  '  make build           Build the registry and Web assets' \
	  '  make browser         Install the pinned Chromium test browser' \
	  '  make web-test        Exercise visible workflows in Chromium' \
	  '  make web-live-test   Exercise browser workflows against the built registry' \
	  '  make integration     Test stock Terraform and OpenTofu against the service' \
	  '  make integration-linux  Run the stock-client suite in isolated Docker' \
	  '  make verify-storage  Verify cloud SDK paths against local emulators' \
	  '  make verify          Run bounded formal laws and negative controls' \
	  '  make dev             Build and run an empty registry on loopback' \
	  '  make demo            Run a disposable registry with fixture releases' \
	  '  make demo-check      Exercise the demo startup and publication path' \
	  '  make agent-check     Verify the shipped skill workflows with the real CLI'

setup:
	$(GO) mod download
	$(NPM) --prefix web ci --ignore-scripts --no-audit --no-fund

build: build-go
	$(NPM) --prefix web ci --ignore-scripts --no-audit --no-fund
	$(NPM) --prefix web run build

build-go:
	mkdir -p build
	CGO_ENABLED=0 $(GO) build -mod=readonly -trimpath -o build/infracairn ./cmd/infracairn

check: go-check web-check

go-check:
	@files=$$(gofmt -l cmd deploy/container internal); \
	  if [ -n "$$files" ]; then printf '%s\n' "$$files" >&2; exit 1; fi
	$(GO) vet -mod=readonly ./...
	$(GO) test -mod=readonly -race ./...

web-check:
	$(NPM) --prefix web ci --ignore-scripts --no-audit --no-fund
	$(NPM) --prefix web run check

browser:
	cd web && ./node_modules/.bin/playwright install chromium

web-test:
	$(NPM) --prefix web run test

web-live-test: build
	$(PYTHON) web/tests/serve-live.py
	$(PYTHON) web/tests/serve-authenticated.py

integration: build-go
	$(PYTHON) integration/run.py build/infracairn
	$(GO) test -mod=readonly -tags=integration -run '^TestEngineProviderConstraintAgreement$$' ./internal/contracts

integration-linux:
	$(PYTHON) integration/linux.py

verify-storage:
	$(PYTHON) internal/blob/run-emulators.py

verify:
	$(PYTHON) verification/verify.py

dev: build
	INFRACAIRN_ALLOW_HTTP_LOOPBACK=true build/infracairn serve

demo: build
	$(PYTHON) demo/run.py --port $(DEMO_PORT)

demo-check: build
	$(PYTHON) demo/run.py --check

agent-check: build-go
	$(PYTHON) skills/infracairn/tests/test_workflow.py build/infracairn
