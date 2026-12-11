# Live browser verification

Run the public registry workflows in Chromium, Firefox, and WebKit from the repository root. The runner starts a disposable loopback registry and publishes the demo releases before launching the tests.

```sh
make build
export PLAYWRIGHT_BROWSERS_PATH="$(mktemp -d)"
web/node_modules/.bin/playwright install --only-shell chromium firefox webkit
python3 web/tests/serve-live.py --browser all
```

This procedure downloads all three Playwright browsers into one writable directory. Reuse an existing `PLAYWRIGHT_BROWSERS_PATH` across runs to keep the downloads. macOS and Linux hosts with the required browser libraries already installed can use this procedure without administrator access. The Playwright browser guide lists platform requirements. [Playwright browser installation](https://playwright.dev/docs/browsers)

To isolate a failure, change `all` to `chromium`, `firefox`, or `webkit`. The existing Chromium-only invocation also accepts `CHROME_PATH` for an installed Chrome. When all engines are selected, the runner uses Playwright’s pinned binaries.

Run the mock-backed browser suite with `make web-test` or `npm --prefix web test`. Each fixture run starts its own Vite app on an OS-assigned loopback port and prints its URL. Pass Playwright options after `--`, for example `npm --prefix web test -- --grep 'provider schema'`.

Each invocation writes to its own directory under `web/test-results`. Public test failures link to the retained trace. To rerun failures from a particular invocation, pass its `.last-run.json` to Playwright with `--last-failed-file` and `--last-failed`. The authenticated suite keeps tracing off to protect its disposable credential. [Playwright test options](https://playwright.dev/docs/test-cli)

## What the public matrix checks

- Start from the seeded catalog, search by coordinate, and activate the intended result by keyboard. Open its contract, comparison, and install tabs. The compare URL includes the selected baseline, and its focused disclosure reveals the missing-to-required change.
- Select OpenTofu and verify that the instructions preserve the exact release and name its required argument. Return using the catalog breadcrumb and check focus on the original search result.
- Check horizontal reflow of the catalog, expanded contract, expanded comparison, and install view at 320 CSS pixels. Verify that contract motion is disabled under reduced motion.
- Check keyboard activation, focus outline, and reflow at 768 CSS pixels with forced colors and a 200% root text size. This sets the page’s root text size in the browser rather than using browser zoom.
- Reject cross-origin requests during the catalog-to-install journey and count any page errors.

The named-role selectors check the controls’ exposed labels and states. This automated coverage leaves native Safari, mobile devices, and assistive-technology speech open. For a manual pass, open the demo in Safari with VoiceOver or Firefox with NVDA. Navigate the catalog, release sections, baseline selector, change disclosure, install configuration, and breadcrumb using the keyboard. Confirm that the current section and disclosure state are conveyed, the exact version and required input are read, and focus returns to the selected package after leaving the release.

## Signed provider schema journey

After the build and Chromium setup, run `python3 web/tests/serve-authenticated.py` from the repository root. The runner generates two inert signed provider archives with a disposable signing key. It submits sample CLI-format schema documents to the real registry, then exercises declaration browsing, archive provenance, the exact Terraform comparison, and a missing OpenTofu baseline. The provider executable never runs during this fixture. The public key and archive digests are exposed to the test registry. The private key exists only in the fixture generator’s process memory.

## Linux reflow regression

GitHub Actions reported a 338-pixel layout at a 320-pixel viewport. Ubuntu’s DejaVu Sans profile gave the native schema context selector a 326-pixel intrinsic width. The label fit the page while its implicit grid track overflowed. The explicit minimum track size now keeps the selector inside the label. The provenance disclosure shows the full context.

Run the check with the same browser build and font families from a disposable Ubuntu container. The copy keeps the container’s dependencies and diagnostics outside the checkout.

```sh
scratch_dir=$(mktemp -d)
cp web/package.json web/package-lock.json web/index.html web/tsconfig.json web/*.config.ts "$scratch_dir/"
cp -R web/src web/public web/tests "$scratch_dir/"
docker run --rm --platform linux/amd64 --ipc=host -v "$scratch_dir:/work" -w /work \
  mcr.microsoft.com/playwright:v1.66.0-noble bash -lc '
    apt-get update -qq &&
    apt-get install -y --no-install-recommends fonts-dejavu-core fonts-dejavu-mono fonts-ubuntu &&
    npm ci --ignore-scripts --no-audit --no-fund &&
    npm test -- --grep "provider schema scopes a searchable nested declaration"
  '
```
