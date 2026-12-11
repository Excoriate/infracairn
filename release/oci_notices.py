"""Collect dependency notices from the exact inputs of the OCI build."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path, PurePosixPath

from build import collect, list_json, notices
from common import Refused, json_bytes, need, read_json, sha_file

BINARY_PACKAGES = {
    "infracairn": "github.com/Excoriate/infracairn/cmd/infracairn",
    "infracairn-health": "github.com/Excoriate/infracairn/deploy/container/health",
}
LICENSE = re.compile(r"(?:LICEN[CS]ES?|COPYING)(?:[._-].*)?", re.IGNORECASE)
PACKAGE_INTEGRITY = re.compile(r"sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2}")
MODULE_SUM = re.compile(r"h1:[A-Za-z0-9+/]{43}=")


def relative_name(name: str) -> Path:
    parts = PurePosixPath(name)
    need(parts.parts and parts.as_posix() == name and not parts.is_absolute() and ".." not in parts.parts
         and not any(ord(ch) < 33 or ch == "\\" for ch in name), "invalid dependency inventory path")
    return Path(name)


def checked_directory(directory: Path, root: Path) -> Path:
    need(directory.is_dir() and directory.resolve() == directory and directory.is_relative_to(root),
         "dependency directory escaped its build input")
    return directory


def record_licenses(output: Path, group: Path, source: Path) -> list[dict]:
    entries = notices(source)
    need(entries and all(not path.is_symlink() for path in entries) and
         any(LICENSE.fullmatch(path.name) and path.stat().st_size > 0 for path in entries),
         f"missing regular license in dependency {group.as_posix()}")
    license_root = output / "licenses"
    collect(license_root / group, source)
    return [{"path": (group / item.name).as_posix(), "sha256": sha_file(license_root / group / item.name)}
            for item in entries]


def go_inventory(builder: Path, target: str, output: Path) -> None:
    build_output = builder / "out"
    modules = {}
    for package in list_json((build_output / "go-packages.json").read_text(encoding="utf-8")):
        module = package.get("Module")
        if module and not module.get("Main"):
            need(not module.get("Replace"), "OCI inventory refuses substituted Go modules")
            identity = (module["Path"], module["Version"])
            need(modules.get(identity, module) == module, "inconsistent resolved Go module metadata")
            modules[identity] = module

    version = None
    shipped = {}
    binaries = []
    for name, package in BINARY_PACKAGES.items():
        info = read_json(build_output / f"{name}-buildinfo.json")
        settings = {item["Key"]: item["Value"] for item in info["Settings"]}
        need(info["Path"] == package and f'{settings.get("GOOS")}-{settings.get("GOARCH")}' == target
             and settings.get("CGO_ENABLED") == "0", "Go binary build information differs from the OCI target")
        go_version = info["GoVersion"]
        need(isinstance(go_version, str) and re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", go_version) and
             (version is None or version == go_version), "Go binaries have inconsistent toolchain versions")
        version = go_version
        identities = []
        for module in info.get("Deps") or []:
            path, selected, digest = module["Path"], module["Version"], module.get("Sum")
            key = path, selected
            need(not module.get("Replace") and key in modules and
                 isinstance(digest, str) and MODULE_SUM.fullmatch(digest) and
                 modules[key].get("Sum", digest) == digest and shipped.get(key, digest) == digest,
                 "shipped Go module differs from resolved metadata")
            identities.append({"module": path, "version": selected})
            shipped[key] = digest
        binaries.append({"name": name, "sha256": sha_file(build_output / name),
                         "modules": sorted(identities, key=lambda item: (item["module"], item["version"]))})

    inventory = []
    for (name, selected), digest in sorted(shipped.items()):
        package = modules[name, selected]
        path = PurePosixPath(package["Dir"])
        need(path.is_absolute() and ".." not in path.parts, "unexpected Go module directory")
        directory = checked_directory(builder / path.relative_to("/"), builder / "go" / "pkg" / "mod")
        license_group = Path("go") / relative_name(name)
        inventory.append({"module": name, "version": selected, "sum": digest,
                          "licenses": record_licenses(output, license_group, directory)})
    goroot = checked_directory(builder / "usr" / "local" / "go", builder)
    toolchain = {"version": version, "licenses": record_licenses(output, Path("go-toolchain"), goroot)}
    (output / "dependencies.json").write_bytes(json_bytes({
        "target": target, "go_toolchain": toolchain, "binaries": binaries, "go": inventory,
    }))


def npm_inventory(web: Path, output: Path) -> None:
    inventory = []
    for path, package in sorted(read_json(web / "package-lock.json")["packages"].items()):
        if not path or package.get("dev"):
            continue
        relative = relative_name(path)
        integrity = package.get("integrity")
        need(path.startswith("node_modules/") and not package.get("link") and
             isinstance(integrity, str) and PACKAGE_INTEGRITY.fullmatch(integrity),
             "unexpected npm package path or missing pack integrity")
        directory = checked_directory(web / relative, web / "node_modules")
        metadata = read_json(directory / "package.json")
        need(metadata["version"] == package["version"], "installed npm dependency differs from the lock")
        license_group = Path("npm") / relative.relative_to("node_modules")
        inventory.append({"package": metadata["name"], "version": package["version"], "path": path,
                          "integrity": integrity, "licenses": record_licenses(output, license_group, directory)})
    need(inventory, "OCI browser dependency inventory is empty")
    (output / "web-dependencies.json").write_bytes(json_bytes({"npm": inventory}))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", required=True, type=Path)
    parser.add_argument("--web", required=True, type=Path)
    parser.add_argument("--target", required=True, choices=["linux-amd64", "linux-arm64"])
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        args.output.mkdir()
        go_inventory(args.go.resolve(), args.target, args.output)
        npm_inventory(args.web.resolve(), args.output)
    except Refused as error:
        print(f"OCI dependency collection refused: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError):
        print("OCI dependency collection could not read valid build metadata", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
