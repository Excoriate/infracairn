# Contributing to InfraCairn

Start with the [product requirements](.ai/PRD.md) and [research index](.ai/research/00-start-here.md). The [benchmark plan](.ai/research/05-delivery-and-benchmarks.md) records the proposed comparison cases.

## Toolchain

| Task | Tools used by CI |
| --- | --- |
| Check and build the Go service and web app | Just 1.59.0, Go 1.27.5 from [go.mod](go.mod), golangci-lint 2.16.0, and Node.js 26.15.0 with npm |
| Exercise registry installation | Terraform 1.17.3 and OpenTofu 1.13.11. The [CI workflow](.github/workflows/ci.yml) verifies the two archive hashes before installing them. |
| Check the formal laws | Python 3.11 or later and Java 17 or later. See the [laws](verification/laws.md) for proof boundaries. |

These are contributor and CI tool versions. The release qualification records which target versions and platforms have usable artifacts. When changing the stock CLI versions, verify the upstream checksum manifests before updating the matching archive hashes in CI.

## First contributor run

Run `just` to see the recipes. On a clean checkout, `just check` validates the golangci-lint configuration, checks source formatting, runs Go linters and race tests, and checks TypeScript with the locked web dependencies. Run `just demo-check` to exercise publication, the public catalog, the CLI comparison and exact archive retrieval. Run `just demo` for an interactive loopback instance or follow a [runnable example](examples/README.md).

For browser changes, run `just browser` once to install the pinned Chromium browser, then `just web-test`. Run `just web-live-test` for public and authenticated workflows against the built registry. `CHROME_PATH` can select an existing compatible Chromium executable locally. Run `just agent-check` for the bundled skill’s CLI workflows. Use `just integration-linux` to exercise stock clients and cold recovery inside Docker with external networking disabled. [Integration guide](integration/README.md) · [Existing-state upgrade rehearsal](integration/upgrade/README.md) · [Formal laws and controls](verification/README.md)

## Changes and evidence

Describe the user task, how the change affects callers, and how to observe the new behavior. Include a realistic failure case for changes to registry protocols, authorization, artifact publication, storage, or recovery. Identify which CLI and platform versions your test exercises.

Keep source, tests, and release evidence together. When changing a verified law or implementation boundary, update its correspondence and rerun the documented formal checks. Treat a passing model, code coverage, and a working client installation as different evidence.

For UI changes, follow the [design contract](DESIGN.md) and show the affected task on wide and narrow screens, including focus and reduced motion. Include the relevant loading, empty, or refusal state when the change affects it.

Submit changes through a pull request against `main` and include the commands and results a reviewer can reproduce. The GitHub Actions `CI required` check aggregates the verification jobs. Use synthetic fixtures. Remove company names, access tokens, raw Terraform plans, state, private URLs, and customer data before sharing logs or attachments. Keep sensitive security material private.
