# The InfraCairn demo

[Watch the walkthrough](tour.webm) · [Catalog](catalog.png) · [Release comparison](compare.png) · [Mobile contract](mobile-contract.png)

The demo uses a running InfraCairn registry with six fixture releases across four packages. The published module archives are deterministic and contain no cloud resources. The catalog, type information, change report, and install instructions all come from the registry.

## Walkthrough transcript

| Approximate time | What happens |
| --- | --- |
| 0:00–0:09 | Search the public catalog for `atlas/network` and open version `1.4.0`. |
| 0:09–0:18 | Open the module contract and expand the `subnet` input to inspect its nested attributes. |
| 0:18–0:25 | Compare `1.3.2` and `1.4.0`. The registry shows `routing_domain` changing from absent to required and marks it as a potential break. |
| 0:25–0:32 | Compare `1.3.1` and `1.3.2` to see `ipv6` change from absent to optional. |
| 0:32–0:39 | Return to `1.4.0` and select OpenTofu. The snippet pins the source and version. Required inputs calls out `subnet` before the `tofu init` command. |

The 39-second recording is silent and uses VP9 WebM at 1440 × 900. The demo validates the native download endpoint and checks the fetched archive digest against the published manifest. The loopback server uses HTTP for browsing. Refer to the [deployment guide](../../deploy/README.md) for registry installation with stock clients over HTTPS.

## Reproduce the demo

From the repository root, run `make demo` to build and start the seeded registry. The command prints a loopback URL. Stop it with Ctrl+C to discard the fixture data.

To capture the tour from a built checkout, use Playwright's Chromium and recording dependencies:

```sh
make build
make browser
python3 demo/run.py --port 8080 --capture docs/media
```

Set `CHROME_PATH` to use an installed Chromium binary. The capture still uses Playwright's recording encoder. Browser requests stay within the demo registry origin.
