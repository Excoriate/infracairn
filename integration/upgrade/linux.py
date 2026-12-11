#!/usr/bin/env python3
"""Build a disposable, offline Linux container for the pinned upgrade rehearsal."""

from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import linux


def main() -> None:
    docker, builder = linux.local_docker()
    run_id = secrets.token_hex(8)
    image = f"infracairn-stateful-fixture:{run_id}"
    target = f"infracairn-stateful-{run_id}"
    label = f"{linux.LABEL}={run_id}"
    resources = [("container", target), ("image", image)]
    with tempfile.TemporaryDirectory(prefix="infracairn-stateful-linux-") as scratch:
        workspace = Path(scratch)
        linux.copy_sources(workspace)
        tools = workspace / "tools"
        tools.mkdir()
        for name, (url, digest) in linux.CLIENTS.items():
            linux.fetch_client(name, url, digest, workspace)

        # The upgrade fixture rides atop the shared pinned integration image.
        # The build context contains just the checked-in Python runner.
        runner = workspace / "upgrade"
        runner.mkdir()
        shutil.copyfile(Path(__file__).with_name("run.py"), runner / "run.py")
        try:
            linux.command(
                *docker, "buildx", "build", "--builder", builder, "--load", "--platform", linux.PLATFORM,
                "--label", label, "--tag", image, "--file", str(workspace / "integration/Dockerfile"),
                str(workspace),
            )
            linux.run_gate(
                docker, target, label, "old-state upgrade gate", image,
                options=(
                    "--mount", f"type=bind,source={runner},target=/suite/upgrade,readonly",
                    "--entrypoint", "python3",
                ),
                arguments=("/suite/upgrade/run.py", "/usr/local/bin/infracairn"),
            )
        finally:
            remaining = linux.cleanup(docker, resources, run_id)
            if remaining:
                raise RuntimeError("Docker fixture cleanup failed\n" + "\n".join(remaining))
        print(f"Removed the labeled upgrade image and container ({run_id}).")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Stateful upgrade rehearsal interrupted")
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Stateful upgrade rehearsal failed: {type(error).__name__}")
