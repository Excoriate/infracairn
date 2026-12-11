# Install exact packages with the stock clients

From the repository root, run the sandboxed integration example. It requires
Python 3.11 or newer and a local Docker Engine with Buildx and Linux amd64
support. Preparation downloads the checksum-pinned Terraform and OpenTofu
archives and builds the fixture image. The test containers disable external
networking.

```sh
just integration-linux
```

The fixture starts the registry over trusted HTTPS in the container. Both
clients install a module and a signed provider, then resolve the provider
through a mirror using its original address. The cold restore runs in a fresh
container and checks that the original lockfile bytes survive. Look for the
Terraform and OpenTofu `PASS` lines and `TestBundleColdRestoreClients` in the
output. [Integration guide](../../integration/README.md)

The fixture disposes of its registry data, TLS keys, client configurations and
labeled containers. It keeps your host trust store untouched. Terraform and
OpenTofu start native discovery over HTTPS. The browser demo uses HTTP on
loopback for quick local review. [Terraform discovery reference](https://developer.hashicorp.com/terraform/internals/remote-service-discovery) · [OpenTofu discovery reference](https://opentofu.org/docs/internals/remote-service-discovery/)
