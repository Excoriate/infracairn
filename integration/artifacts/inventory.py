"""Independently verify dependency declarations against released OCI bytes."""

import hashlib
import json
import re
from pathlib import PurePosixPath

from probe import require


LICENSE_NAME = re.compile(r"(?:LICEN[CS]ES?|COPYING)(?:[._-].*)?", re.IGNORECASE)
SHA256 = re.compile(r"[0-9a-f]{64}")


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    result = json.loads(path.read_bytes())
    require(isinstance(result, dict), f"expected an object in {path.name}")
    return result


def group_files(root, group):
    files = root / group
    require(files.is_dir(), f"missing license group {group}")
    return {path.relative_to(root).as_posix() for path in files.iterdir() if path.is_file()}


def dependency_notices(root, archive, group, declared):
    require(isinstance(declared, list) and declared, f"missing license claims for {group}")
    seen = set()
    for entry in declared:
        name, digest = entry["path"], entry["sha256"]
        path = PurePosixPath(name)
        require(not path.is_absolute() and "\\" not in name and ".." not in path.parts
                and path.parent.as_posix() == group and path.as_posix() == name,
                f"unsafe license location for {group}")
        require(name not in seen and SHA256.fullmatch(digest), f"duplicate or invalid license digest for {group}")
        found = root / name
        prior = archive / "licenses" / name
        require(not found.is_symlink() and found.is_file() and found.stat().st_size > 0
                and file_hash(found) == digest, f"published license bytes differ for {name}")
        require(prior.is_file() and file_hash(prior) == digest, f"archive and image license bytes differ for {name}")
        seen.add(name)
    require(any(LICENSE_NAME.fullmatch(PurePosixPath(name).name) for name in seen),
            f"missing LICENSE or COPYING in {group}")
    require(seen == group_files(root, group) == group_files(archive / "licenses", group),
            f"license declarations and installed files disagree for {group}")
    return seen


def keyed(rows, keys, message):
    require(isinstance(rows, list), message)
    by_key = {tuple(row[field] for field in keys): row for row in rows}
    require(len(by_key) == len(rows), message)
    return by_key


def verify_inventory(inventory, licenses, archive, binaries, lock, target):
    """Binaries maps each copied executable name to its path and Go build info."""
    go = read(inventory / "dependencies.json")
    web = read(inventory / "web-dependencies.json")
    archive_go = read(archive / "dependencies.json")
    archive_web = read(archive / "web-dependencies.json")
    require(go["target"] == archive_go["target"] == target, "dependency inventory target differs")
    require(file_hash(licenses / "LICENSE") == file_hash(archive / "LICENSE"), "project license bytes differ")

    built = {row["name"]: row for row in go["binaries"]}
    require(len(built) == len(go["binaries"]) and set(built) == set(binaries),
            "image dependency inventory omits a shipped executable")
    linked = {}
    packages = {"infracairn": "cmd/infracairn", "infracairn-health": "deploy/container/health"}
    for binary, (path, info) in binaries.items():
        recorded = built[binary]
        require(file_hash(path) == recorded["sha256"], f"shipped {binary} bytes differ from dependency inventory")
        settings = {row["Key"]: row["Value"] for row in info["Settings"]}
        require(info["Path"] == "github.com/Excoriate/infracairn/" + packages[binary]
                and settings.get("CGO_ENABLED") == "0"
                and target == "-".join((settings["GOOS"], settings["GOARCH"])),
                f"shipped {binary} build information differs from the OCI variant")
        require(info["GoVersion"] == go["go_toolchain"]["version"], "reported toolchain differs from shipped binary")
        deps = keyed(info.get("Deps") or [], ("Path", "Version"), "duplicate executable dependency")
        declared = keyed(recorded["modules"], ("module", "version"), "duplicate declared executable dependency")
        require(set(deps) == set(declared), f"recorded dependencies differ from {binary} link metadata")
        for identity, entry in deps.items():
            checksum = entry.get("Sum")
            require(isinstance(checksum, str) and checksum and entry.get("Replace") is None
                    and linked.get(identity, checksum) == checksum,
                    "shipped executable substitutes or disagrees on a dependency")
            linked[identity] = checksum

    go_deps = keyed(go["go"], ("module", "version"), "duplicate Go dependency inventory row")
    tar_go_deps = keyed(archive_go["go"], ("module", "version"), "duplicate tar Go dependency inventory row")
    require(linked and set(linked) == set(go_deps) and linked.keys() <= tar_go_deps.keys(),
            "binary, OCI and archive Go dependency inventories disagree")

    paths = dependency_notices(licenses, archive, "go-toolchain", go["go_toolchain"]["licenses"])
    for identity, entry in go_deps.items():
        require(entry["sum"] == linked[identity], f"Go module checksum differs for {entry['module']}")
        paths |= dependency_notices(licenses, archive, "go/" + entry["module"], entry["licenses"])

    web_deps = keyed(web["npm"], ("path", "package", "version"), "duplicate npm dependency inventory row")
    tar_web_deps = keyed(archive_web["npm"], ("path", "package", "version"), "duplicate tar npm inventory row")
    locked = {path: package for path, package in lock["packages"].items() if path and not package.get("dev")}
    require(web_deps and set(web_deps) == set(tar_web_deps) and {key[0] for key in web_deps} == set(locked),
            "OCI, archive and locked npm inventories disagree")
    for identity, entry in web_deps.items():
        path, _, version = identity
        require(path.startswith("node_modules/"), "npm dependency is outside the package root")
        expected = locked[path]
        require(entry["integrity"] == expected["integrity"] and version == expected["version"],
                f"npm dependency differs from the exact source lock for {path}")
        paths |= dependency_notices(licenses, archive, "npm/" + path.removeprefix("node_modules/"), entry["licenses"])

    installed = {path.relative_to(licenses).as_posix() for path in licenses.rglob("*")
                 if path.is_file() and path != licenses / "LICENSE"}
    require(paths == installed, "OCI application license directory has missing or unaccounted files")
    tree = [[name, file_hash(licenses / name)] for name in sorted(paths)]
    canonical = json.dumps(tree, separators=(",", ":"), ensure_ascii=True).encode()
    return {
        "go_modules": len(go_deps), "npm_packages": len(web_deps), "license_files": len(paths),
        "go_toolchain": go["go_toolchain"]["version"],
        "go_inventory_sha256": file_hash(inventory / "dependencies.json"),
        "web_inventory_sha256": file_hash(inventory / "web-dependencies.json"),
        "dependency_notices_sha256": hashlib.sha256(canonical).hexdigest(),
    }
