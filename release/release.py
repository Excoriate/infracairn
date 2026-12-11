#!/usr/bin/env python3
"""Build, qualify and prepare InfraCairn distribution for publication."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile

sys.dont_write_bytecode = True

from build import build
from common import ROOT, Refused, matrix
from gate import SIGNATURES, qualify, sign, trust, verify


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix", help="print the required stable support matrix")
    builder = commands.add_parser("build", help="build deterministic binary and web archives from a Git commit")
    builder.add_argument("--version", required=True)
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument("--oci", type=Path, help="include an existing offline OCI image archive")
    signer = commands.add_parser("sign", help="sign an existing release file with a detached Ed25519 SSH signature")
    signer.add_argument("kind", choices=SIGNATURES)
    signer.add_argument("file", type=Path)
    signer.add_argument("--key", type=Path, required=True)

    verifier = commands.add_parser("verify", help="verify the artifact bytes and signed provenance")
    admission = commands.add_parser("qualify", help="require complete signed evidence before stable admission")
    publisher = commands.add_parser("publish", help="preflight or deliberately publish a qualified GitHub release")
    publisher.add_argument("--repo", required=True, help="exact GitHub OWNER/REPO from provenance")
    publisher.add_argument("--notes-file", type=Path, required=True, help="reviewed public release notes")
    publisher.add_argument("--journal", type=Path, required=True, help="private durable journal for this release tag")
    mode = publisher.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true", help="authorize draft, upload and promotion operations")
    mode.add_argument("--verify-published", action="store_true", help="read back a journaled immutable publication")
    for command in (admission, publisher):
        command.add_argument("--evidence", type=Path, required=True)
    for command in (builder, verifier, admission, publisher):
        command.add_argument("--repository", type=Path, default=ROOT.parent)
        revision_help = "full retained GitHub commit SHA" if command is publisher else "Git ref or exact commit"
        command.add_argument("--revision", required=True, help=revision_help)
    for command in (verifier, admission, publisher):
        command.add_argument("--candidate", type=Path, required=True)
        command.add_argument("--trust", type=Path, required=True, help="release trust file from an independent channel")

    args = parser.parse_args()
    try:
        if args.command == "matrix":
            result = matrix()
        elif args.command == "build":
            result = build(args.repository.resolve(), args.revision, args.version, args.output.absolute(), args.oci)
        elif args.command == "sign":
            result = {"signature": str(sign(args.kind, args.file.absolute(), args.key))}
        elif args.command == "verify":
            result = verify(args.candidate, trust(args.trust), args.repository.resolve(), args.revision)
        elif args.command == "qualify":
            result = qualify(args.candidate, args.evidence, trust(args.trust), args.repository.resolve(), args.revision)
        else:
            from publish import publish

            result = publish(args.candidate, args.evidence, trust(args.trust), args.repository.resolve(), args.revision,
                             args.repo, args.notes_file, args.journal, execute=args.execute,
                             published_only=args.verify_published)
    except subprocess.CalledProcessError as error:
        print(f"Release refused: {error.cmd[0]} exited with status {error.returncode}", file=sys.stderr)
        return 2
    except (Refused, OSError, ValueError, TypeError, KeyError, tarfile.TarError,
            subprocess.TimeoutExpired) as error:
        print(f"Release refused: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
