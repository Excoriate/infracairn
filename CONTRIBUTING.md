# Contributing to InfraCairn

Start with the [product requirements](.ai/PRD.md) and [research index](.ai/research/00-start-here.md). The [benchmark plan](.ai/research/05-delivery-and-benchmarks.md) records the proposed comparison cases.

## Toolchain

| Task | Tools used by CI |
| --- | --- |
| Check and build the Go service and WebView | GNU Make, Go toolchain from [go.mod](go.mod), and Node.js 26.15.0 with npm |
| Exercise registry installation | Terraform 1.17.3 and OpenTofu 1.13.11. The [CI workflow](.github/workflows/ci.yml) verifies the two archive hashes before installing them. |
| Check the formal laws | Python 3.11 or later and Java 17 or later. See the [laws](verification/laws.md) for proof boundaries. |

These are contributor and CI tool versions. The release qualification records which target versions and platforms have usable artifacts. When changing the stock CLI versions, verify the upstream checksum manifests before updating the matching archive hashes in CI.

## First contributor run

On a clean checkout, run `make check`. It checks formatting without changing files, vets and tests the Go packages with the race detector, resolves the Web lockfile, and checks TypeScript. Run `make demo-check` to build the product and exercise the real CLI, publication, catalog and exact archive retrieval against an isolated local instance. Run `make demo` to explore that instance interactively.

For browser changes, run `make browser` once after `make setup`, then `make web-test`. Run `make web-live-test` to exercise public and authenticated workflows against the built registry. If you already have a compatible Chromium executable, `CHROME_PATH` selects it for a local test. Run `make agent-check` for the packaged skill’s CLI workflows. Use `make integration-linux` to run the stock-client suite and cold recovery inside Docker with external networking disabled. [Integration guide](integration/README.md) · [Old-state upgrade rehearsal](integration/upgrade/README.md) · [Formal laws and controls](verification/README.md)

## Changes and evidence

Describe the user task, how the change affects callers, and how to observe the new behavior. Include a realistic failure case for changes to registry protocols, authorization, artifact publication, storage, or recovery. Identify which CLI and platform versions your test exercises.

Keep source, tests, and release evidence together. When changing a verified law or implementation boundary, update its correspondence and rerun the documented formal checks. Treat a passing model, code coverage, and a working client installation as different evidence.

For UI changes, follow the [design contract](DESIGN.md) and show the affected task on wide and narrow screens, including focus and reduced motion. Include the relevant loading, empty, or refusal state when the change affects it.

Use synthetic fixtures. Remove company names, access tokens, raw Terraform plans, state, private URLs, and customer data before sharing logs or attachments. Use a pull request for contributions and include the commands and results a reviewer can reproduce. GitHub issues are public where the repository is public. Keep sensitive security material private.
