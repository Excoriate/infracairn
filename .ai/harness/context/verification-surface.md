---
schema: verification-surface/v1
generated_at: 2026-12-11T11:19:59Z
source_fingerprint: sha256:6ad4ee11a824a5a4a5830255f8ebafe0a177f89b62806cb1f633bf23f769a83e
status: fresh
ci_relation: drift
---
# Verification Surface

Select every row matching the changed paths. Only `discriminating` evidence can close a behavioral claim; other states expose a check or a promotion blocker, not correctness.

| Match | State | Command | Pass proves | Does not prove | CI |
|---|---|---|---|---|---|
| `**/*.go` | `runnable` | `/opt/homebrew/Cellar/golangci-lint/2.16.0/bin/golangci-lint run` | the Go module satisfies declared golangci-lint rules | tests or runtime behavior | `drift` |
| `**/*.go` | `declared-but-unverified` | `/opt/homebrew/Cellar/go/1.27.5/libexec/bin/go test ./...` | the Go module test suite completes | external systems or untested build tags | `drift` |
| `**/*` | `declared-but-unverified` | `client-native LSP diagnostics` | the configured language server reports no selected diagnostics | tests, build, runtime behavior, or client-independent availability | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile _go-check` | the declared Just recipe _go-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile _web-check` | the declared Just recipe _web-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile agent-check` | the declared Just recipe agent-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile check` | the declared Just recipe check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile demo-check` | the declared Just recipe demo-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile lint` | the declared Just recipe lint completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `discriminating` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile release-check` | the declared Just recipe release-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile verify` | the declared Just recipe verify completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile verify-storage` | the declared Just recipe verify-storage completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile web-live-test` | the declared Just recipe web-live-test completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `runnable` | `/opt/homebrew/Cellar/just/1.59.0/bin/just --justfile Justfile web-test` | the declared Just recipe web-test completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `web/**` | `runnable` | `/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js run check` | the repository package script check completed | implicit dependency installation, other scripts, or unasserted runtime behavior | `drift` |
| `web/**` | `runnable` | `/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js run test` | the repository package script test completed | implicit dependency installation, other scripts, or unasserted runtime behavior | `drift` |

