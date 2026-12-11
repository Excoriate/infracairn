# Review a network module upgrade

From the repository root, run `just demo 8085`. The demo starts InfraCairn on
loopback and publishes a catalog of six fixture releases. Its network module
returns a subnet profile and creates no cloud resources. Stop it with Ctrl-C to
remove its temporary catalog and archives.

Open the [local catalog](http://127.0.0.1:8085), select `atlas/network/aws`, and
open **Compare** for version `1.4.0` against `1.3.2`. The new
`var.subnet.routing_domain` attribute requires a string, so callers that omit it
need a configuration change. The comparison identifies `main.tf` and shows
what each version declares.

In a second terminal at the repository root, run the same comparison through
the public CLI.

```sh
python3 examples/network-upgrade/review.py
```

The JSON contains both exact release IDs, the module archives' recorded SHA-256
digests, and the changes. Expect a `breaking` change for
`var.subnet.routing_domain`. Compare the two older versions to see an optional
field addition.

```sh
python3 examples/network-upgrade/review.py --before 1.3.1 --after 1.3.2
```

Expect `var.subnet.ipv6` to change from absent to optional and carry the
`review` severity. Both observations describe the declared interface. To see
an upgrade against existing state, run the [older-state rehearsal](../../integration/upgrade/README.md).

The example uses anonymous HTTP reads on loopback. Run the separate
[stock-client example](../stock-clients/README.md) for native installs over HTTPS.
