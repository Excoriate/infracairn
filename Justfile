set minimum-version := '1.55.0'
set default-list
set positional-arguments

export GOTOOLCHAIN := 'go1.27.5'
export GOWORK := 'off'

[doc('Run a disposable registry with searchable fixture releases')]
[group('develop')]
demo port='0': build
    python3 demo/run.py --port "$1"

[doc('Build and start an empty loopback registry')]
[group('develop')]
dev: build
    INFRACAIRN_ALLOW_HTTP_LOOPBACK=true build/infracairn serve

[doc('Resolve the locked Go and web dependencies')]
[group('develop')]
setup: _go-deps _web-deps

[doc('Build the registry binary and bundled web application')]
[group('develop')]
build: build-go _web-deps
    npm --prefix web run build

[doc('Build the CLI and registry binary at build/infracairn')]
[group('develop')]
build-go:
    mkdir -p build
    CGO_ENABLED=0 go build -mod=readonly -trimpath -o build/infracairn ./cmd/infracairn

[doc('Check the Justfile, Go lint, race tests, and web types')]
[group('verify')]
check: lint _go-check _web-check
    just --fmt --check

[doc('Verify the golangci-lint v2 configuration and check Go source')]
[group('verify')]
lint:
    @test "$(golangci-lint version --short)" = "$(sed 's/^v//' .golangci-lint-version)" || { printf '%s\n' 'Install the golangci-lint release recorded in .golangci-lint-version.' >&2; exit 1; }
    golangci-lint config verify
    golangci-lint run

[doc('Install the project-pinned Chromium test browser')]
[group('verify')]
[working-directory('web')]
browser *options: _web-deps
    ./node_modules/.bin/playwright install "$@" chromium

[doc('Run browser workflows against isolated fixtures')]
[group('verify')]
web-test *options: _web-deps
    npm --prefix web run test -- "$@"

[doc('Run browser workflows against the built registry')]
[group('verify')]
web-live-test: build
    python3 web/tests/serve-live.py
    python3 web/tests/serve-authenticated.py

[doc('Check demo startup, publication, archive retrieval, and the public example')]
[group('verify')]
demo-check: build
    python3 demo/run.py --check

[doc('Exercise the shipped agent skill against the real CLI')]
[group('verify')]
agent-check: build-go
    python3 skills/infracairn/tests/test_workflow.py build/infracairn

[doc('Test native Terraform and OpenTofu protocols and version selection')]
[group('verify')]
integration: build-go
    python3 integration/run.py build/infracairn
    go test -mod=readonly -tags=integration -run '^TestEngineProviderConstraintAgreement$' ./internal/contracts

[doc('Run stock-client installation and cold recovery in isolated Docker')]
[group('verify')]
integration-linux:
    python3 integration/linux.py

[doc('Verify S3 and Azure SDK behavior against local emulators')]
[group('verify')]
verify-storage:
    python3 internal/blob/run-emulators.py

[doc('Run bounded formal laws and valid and invalid controls')]
[group('verify')]
verify:
    python3 verification/verify.py

[doc('Test release tooling, demo process cleanup, and backup checks')]
[group('verify')]
release-check:
    python3 -B -m unittest discover -s demo
    python3 -B -m unittest discover -s release
    python3 -B -m unittest discover -s integration/artifacts
    python3 -B -m unittest discover -s integration/backup
    python3 -B -m unittest discover -s integration -p 'test_oci_wire.py'

[private]
_go-deps:
    go mod download
    go mod verify

[private]
_go-check:
    @test "$(go env GOVERSION)" = "$(sed -n 's/^toolchain //p' go.mod)" || { printf '%s\n' 'The Justfile Go version must match the toolchain in go.mod.' >&2; exit 1; }
    go mod tidy -diff
    go vet -mod=readonly ./...
    go test -mod=readonly -race ./...

[private]
_web-deps:
    npm --prefix web ci --ignore-scripts --no-audit --no-fund

[private]
_web-check: _web-deps
    npm --prefix web run check
