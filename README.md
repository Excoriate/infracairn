![InfraCairn, a cairn set against the contour lines of a field atlas](docs/media/banner.webp)

# InfraCairn

[![Build and verification](https://github.com/Excoriate/infracairn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Excoriate/infracairn/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-315847)](LICENSE)

**A self-hosted Terraform and OpenTofu registry for reviewing upgrades before you adopt them.** Inspect the exact module or provider release, see what its contract changes, and use your existing CI to record which consumers tested it.

**Early development.** Run it locally to explore the workflows. Stable support and distribution depend on the [release qualification gates](RELEASE.md).

[Quickstart](#run-it-locally) · [Examples](examples/README.md) · [CLI and agents](#use-the-cli-and-agent-skill) · [Self-host](deploy/README.md) · [Contribute](CONTRIBUTING.md)

## Review an upgrade

In the example network module, version `1.4.0` adds a required `routing_domain` field to the existing `subnet` input. The comparison shows the exact field and source location. Compatibility evidence is tied to the candidate archive and the consumer workflow that tested it. The same release view can compare [recorded provider interfaces](docs/provider-schema.md) for a specific engine, archive, and platform.

[![InfraCairn showing changes between two network-module contracts](docs/media/compare.png)](docs/media/tour.webm)

[Watch the walkthrough](docs/media/tour.webm) · [Mobile contract view](docs/media/mobile-contract.png) · [Reproduce the captures](docs/media/README.md)

## Run it locally

From a clone, use [Just](CONTRIBUTING.md#toolchain), Go, Node.js, npm, and Python to start the disposable demo.

```sh
just demo 8085
```

Open [the local registry](http://127.0.0.1:8085), select `atlas/network/aws`, and open **Compare**. The demo publishes six fixture releases into a temporary catalog. Ctrl-C stops the registry and removes its data.

Run the same comparison from a second terminal with `python3 examples/network-upgrade/review.py`. The [examples](examples/README.md) include a compatible upgrade and native Terraform and OpenTofu installs over trusted HTTPS.

## Use the CLI and agent skill

With the demo running, resolve the versions for the same module.

```sh
env -u INFRACAIRN_TOKEN -u INFRACAIRN_CA_FILE \
  build/infracairn --url http://127.0.0.1:8085 --allow-http-loopback \
  versions --kind module --namespace atlas --name network --system aws
```

The CLI returns visible versions and release IDs as JSON. Use those IDs with
`compare` or ask an agent with the shipped skill to resolve and compare them.

> In the local InfraCairn demo at `http://127.0.0.1:8085`, compare
> `atlas/network/aws` from `1.3.2` to `1.4.0`. Which callers need to change, and
> what evidence covers their upgrade? Use anonymous reads.

The skill guides the agent through the same CLI used by developers and CI. It
keeps interface changes, observed consumer results, and approval separate. It
also explains how to verify an authorized write after a lost response. [Shipped agent skill](skills/infracairn/SKILL.md) · [CLI operations](skills/infracairn/references/cli-operations.md)

![InfraCairn catalog with search, namespace and package filters, and exact release links](docs/media/catalog.png)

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
digest and fencing publication during cutover. The
[backup and upgrade guide](docs/backup-and-upgrade.md) covers restoring the
catalog and its referenced artifacts together.

The [formal verification guide](verification/README.md) records bounded laws and the corresponding runtime checks. [Product requirements](.ai/PRD.md) and [research](.ai/research/00-start-here.md) explain the intended scope.

## Contribute

Run `just` for the command menu or `just check` for the same Go, lint, race and TypeScript checks used by CI. The [contributor guide](CONTRIBUTING.md) explains the browser, stock-client, agent-skill and formal checks. Report security issues through [the private channel](SECURITY.md).

InfraCairn is available under the [Apache License 2.0](LICENSE).
