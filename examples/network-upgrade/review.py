#!/usr/bin/env python3
"""Compare two releases of the local InfraCairn network fixture."""

import argparse
import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]


def review(binary: Path, port: int, before: str, after: str) -> dict:
    # A fixture review uses public reads. Leave any configured registry credentials alone.
    env = {key: value for key, value in os.environ.items() if not key.startswith("INFRACAIRN_")}
    command = [str(binary), "--url", f"http://127.0.0.1:{port}", "--allow-http-loopback",
               "--timeout", "10s"]

    def cli(*args: str) -> dict:
        result = subprocess.run([*command, *args], env=env, capture_output=True, text=True, timeout=15)
        if result.returncode:
            try:
                message = json.loads(result.stderr)["message"]
            except (json.JSONDecodeError, KeyError, TypeError):
                message = f"The CLI exited with status {result.returncode}."
            raise RuntimeError(f"{args[0]}: {message}")
        return json.loads(result.stdout)

    history = cli("versions", "--kind", "module", "--namespace", "atlas", "--name", "network", "--system", "aws")
    releases = {release["manifest"]["version"]: release for release in history["releases"]}

    def exact(version: str) -> dict:
        if version not in releases:
            raise ValueError(f"atlas/network/aws {version} is unavailable in the local demo.")
        release = releases[version]
        return {
            "version": version,
            "release_id": release["id"],
            "archive_sha256": release["manifest"]["archive"]["sha256"],
        }

    baseline = exact(before)
    candidate = exact(after)
    difference = cli("compare", baseline["release_id"], candidate["release_id"])
    return {"module": "atlas/network/aws", "before": baseline, "after": candidate, "changes": difference["changes"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8085, help="Port printed by the local demo.")
    parser.add_argument("--before", default="1.3.2", help="Exact baseline release version.")
    parser.add_argument("--after", default="1.4.0", help="Exact reviewed release version.")
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "infracairn", help="InfraCairn CLI path.")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not args.binary.is_file():
        parser.exit(1, "Review failed: InfraCairn CLI unavailable. Build it with just build-go.\n")
    try:
        report = review(args.binary.resolve(), args.port, args.before, args.after)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Review failed: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
