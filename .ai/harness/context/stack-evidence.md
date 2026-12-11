# Stack and authority

| Stack | Inventory and local applicability | Authority |
|---|---|---|
| Go HTTP and SQL | `go.mod` declares SDK/runtime requirements; `internal/httpapi/server.go` uses standard Go ServeMux routing and catalog dependency injection. The public source, Docker build and workflow use the pinned toolchain. | [Go module reference](https://go.dev/doc/modules/gomod-ref) |
| Registry protocol | `internal/httpapi/server.go` declares native module/provider/mirror routes. `integration/Dockerfile` and `integration/README.md` cover actual CLI compatibility. | [Module registry](https://developer.hashicorp.com/terraform/internals/module-registry-protocol), [provider registry](https://developer.hashicorp.com/terraform/internals/provider-registry-protocol), [mirror protocol](https://developer.hashicorp.com/terraform/internals/provider-network-mirror-protocol) |
| Browser | `web/package-lock.json` pins the client and harness; the live Playwright fixtures in `web/tests/` exercise real routes. | [Playwright web server and isolation](https://playwright.dev/docs/test-webserver) |
| Formal verification | `verification/obligations.toml`, `verification/controls.toml` and `verification/verify.py` define the tested states and run target. Match claims to the bounds before inferring runtime guarantees. | [TLA+ tools version source](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4) |

Source debt: this inventory sets no stack-wide conventions for SQLite or PostgreSQL
internals, Vite optimization, or provider schema SDK versions.
