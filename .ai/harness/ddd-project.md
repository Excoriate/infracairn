---
name: ddd-project
description: InfraCairn boundaries, primary consumers, and sources of evidence
type: ddd
alwaysApply: true
---
# InfraCairn project intelligence

InfraCairn is an early-development, self-hosted Terraform and OpenTofu module and provider
registry. A team can inspect/publish an exact artifact, review its declared interface
and deployment evidence, and install it with stock clients. Stable qualification is a
separate operator decision governed by [release policy](../../RELEASE.md).

| Area | Source and what to read |
|---|---|
| Product and user flows | [PRD](../PRD.md) and [design contract](../../DESIGN.md) |
| HTTP service and CLI | [module and dependencies](../../go.mod), [runtime wiring](../../cmd/infracairn/serve.go), [wire routes](../../internal/httpapi/server.go), [CLI dispatch](../../internal/cli/cli.go) |
| state and storage | [catalog lifecycle](../../internal/catalog/lifecycle.go), [blob owners](../../internal/blob), [recovery transfer](../../internal/bundle/transfer.go) |
| Browser | [locked React and TypeScript tooling](../../web/package.json), [release UI](../../web/src/release.tsx), [browser matrix](../../web/tests/browser-matrix.md) |
| Developer and CI | [contributor commands](../../CONTRIBUTING.md), [workflow](../../.github/workflows/ci.yml), [offline integration](../../integration/README.md) |
| Release and operations | [formal suite](../../verification/README.md), [deployment](../../deploy/README.md), [release policy](../../RELEASE.md) |
| Tool-specific runtime | [artifact routing](context/routes.md), [agent registry](agent-registry.tsv), [health](health-report.md) |

Use the [read-head](context/routes.md) to select the relevant rules before changing an
owner. The [gotchas](context/gotchas-limitations.md) record the quickest wrong paths to
rule out. Public interfaces belong to the owning native or CLI package. The runnable
example uses an isolated demo catalog, read-only consumer queries, and stock-client
integration checks when the wire behavior needs to be exercised.
