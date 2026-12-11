![InfraCairn, a cairn set against the contour lines of a field atlas](docs/media/banner.webp)

# Review Terraform and OpenTofu module upgrades

**InfraCairn is a self-hosted registry for Terraform and OpenTofu.** Find the exact module or provider release, inspect its contract, and see what the evidence says about adopting it in your stack.

[Run it locally](#run-it-locally) · [Self-host](deploy/README.md) · [Agent skill](skills/infracairn/SKILL.md) · [Contribute](CONTRIBUTING.md)

## A release review

A networking module can keep the same input names while changing a default or removing a historical resource move. InfraCairn extracts contracts from immutable archives and puts source-linked changes beside the exact version you can install. A consuming team can use its existing CI to supply compatibility evidence for the candidate and approval can enforce that evidence.

The same release review can compare [recorded provider interfaces](docs/provider-schema.md)
at one exact platform, engine version, and provider archive.

[![InfraCairn showing changes between two network-module contracts](docs/media/compare.png)](docs/media/tour.webm)

[Watch the 39-second walkthrough](docs/media/tour.webm) · [Mobile contract view](docs/media/mobile-contract.png)

The walkthrough uses fixture modules published to a running local registry. [Capture details](docs/media/README.md)

## Run it locally

Run the demo from a clone with GNU Make, Go, Node.js 26.15, npm, and Python 3 installed.

```sh
make demo DEMO_PORT=8085
```

Open [the local registry](http://127.0.0.1:8085). The demo publishes six fixture releases into a temporary catalog, then serves them on loopback. Open `atlas/network/aws` and switch to **Compare** to inspect the newly required `subnet.routing_domain` field. Stop the demo with Ctrl-C to remove its temporary data.

The same catalog is available to the CLI.

```sh
build/infracairn --url http://127.0.0.1:8085 --allow-http-loopback search network
```

The command returns one JSON value with the packages the current identity can see. Use the [shipped agent skill](skills/infracairn/SKILL.md) for a contract review across two exact release IDs, or run `build/infracairn help` for the CLI contract and exit codes.

![InfraCairn catalog showing its searchable list of module and provider packages](docs/media/catalog.png)

## Operate your own registry

| Environment | Start here |
| --- | --- |
| Local evaluation | [Disposable demo](#run-it-locally) |
| Single-node self-hosting | [Compose and persistent filesystem storage](deploy/README.md#local-compose) |
| Shared deployment | [Kubernetes with PostgreSQL and S3 or Azure Blob](deploy/README.md#kubernetes) |

Use [GitHub App publishing](docs/github-app.md) to stage immutable releases
from tags, [mirror intents](docs/mirror-sync.md) to prewarm exact upstream
provider packages, or [signed recovery bundles](internal/bundle/README.md)
to carry an install set into a disconnected network. The
[storage migration guide](docs/storage-migration.md) covers verifying each
digest and fencing publication during cutover.

InfraCairn is in development. The [release policy](RELEASE.md) defines the stable qualification gates. The [formal verification guide](verification/README.md) records bounded laws and the corresponding runtime checks. [Product requirements](.ai/PRD.md) and [research](.ai/research/00-start-here.md) cover the full product scope.

## Contribute

Run `make check` for the same Go, race, formatting and TypeScript checks used by CI. The [contributor guide](CONTRIBUTING.md) explains the browser, stock-client, agent-skill and formal checks. Report security issues through [the private channel](SECURITY.md).

InfraCairn is available under the [Apache License 2.0](LICENSE).
