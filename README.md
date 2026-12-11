![InfraCairn, a cairn set against the contour lines of a field atlas](docs/media/banner.webp)

# Review Terraform and OpenTofu module upgrades

**InfraCairn is a self-hosted registry for Terraform and OpenTofu.** Find the exact module or provider release, inspect its contract, and see what the evidence says about adopting it in your stack.

[Run it locally](#run-it-locally) · [CLI and agents](#use-the-cli-and-agent-skill) · [Self-host](deploy/README.md) · [Contribute](CONTRIBUTING.md)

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
digest and fencing publication during cutover. The
[backup and upgrade guide](docs/backup-and-upgrade.md) covers restoring the
catalog and its referenced artifacts together.

InfraCairn is in development. The [release policy](RELEASE.md) defines the stable qualification gates. The [formal verification guide](verification/README.md) records bounded laws and the corresponding runtime checks. [Product requirements](.ai/PRD.md) and [research](.ai/research/00-start-here.md) cover the full product scope.

## Contribute

Run `make check` for the same Go, race, formatting and TypeScript checks used by CI. The [contributor guide](CONTRIBUTING.md) explains the browser, stock-client, agent-skill and formal checks. Report security issues through [the private channel](SECURITY.md).

InfraCairn is available under the [Apache License 2.0](LICENSE).
