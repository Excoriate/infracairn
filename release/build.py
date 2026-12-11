"""Build archive candidates from a Git source snapshot."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

from common import MATRIX_FILE, VERSION, filename, json_bytes, matrix, need, revision, run, sha_file, valid
from oci import inspect_oci

PREFIX = "https://github.com/Excoriate/infracairn"
PREDICATE = PREFIX + "/release-provenance/v1"
NOTICE = re.compile(r"(?:LICEN[CS]ES?|COPYING|NOTICE|COPYRIGHT|PATENTS)(?:[._-].*)?", re.IGNORECASE)


def notices(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and NOTICE.fullmatch(p.name))


def collect(destination: Path, directory: Path) -> None:
    entries = notices(directory)
    need(entries, f"dependency has no discoverable license or notice: {destination.as_posix()}")
    destination.mkdir(parents=True, exist_ok=True)
    for path in entries:
        shutil.copyfile(path, destination / path.name)


def list_json(raw: str):
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(raw):
        while offset < len(raw) and raw[offset].isspace():
            offset += 1
        if offset == len(raw):
            return
        value, offset = decoder.raw_decode(raw, offset)
        yield value


def go_inventory(source: Path, target: str, environment: dict, destination: Path) -> None:
    packages = list_json(run(["go", "list", "-mod=readonly", "-deps", "-json", "./cmd/infracairn"], source, env=environment))
    modules = {}
    for package in packages:
        item = package.get("Module")
        if item and not item.get("Main"):
            need("Replace" not in item, "release inventory refuses substituted Go modules")
            modules[item["Path"]] = item
    inventory = []
    for path, module in sorted(modules.items()):
        inventory.append({"module": path, "version": module["Version"]})
        collect(destination / "licenses/go" / path, Path(module["Dir"]))
    goroot = Path(run(["go", "env", "GOROOT"], source, env=environment).strip())
    collect(destination / "licenses/go-toolchain", goroot)
    (destination / "dependencies.json").write_bytes(json_bytes({"target": target, "go": inventory}))


def npm_inventory(source: Path, destination: Path) -> None:
    web = source / "web"
    inventory = []
    for path, package in sorted(json.loads((web / "package-lock.json").read_bytes())["packages"].items()):
        if not path or package.get("dev"):
            continue
        need(path.startswith("node_modules/") and ".." not in Path(path).parts and not package.get("link"),
             "unexpected NPM dependency path or link")
        metadata = json.loads((web / path / "package.json").read_bytes())
        need(metadata["version"] == package["version"], "installed npm dependency differs from the lock")
        inventory.append({"package": metadata["name"], "version": package["version"], "path": path})
        collect(destination / "licenses/npm" / path.removeprefix("node_modules/"), web / path)
    (destination / "web-dependencies.json").write_bytes(json_bytes({"npm": inventory}))


def pack(tree: Path, output: Path, root: str) -> None:
    with output.open("xb") as file, gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as release:
            for path in [tree, *sorted(tree.rglob("*"))]:
                info = tarfile.TarInfo(root if path == tree else root + "/" + path.relative_to(tree).as_posix())
                mode = path.lstat().st_mode
                if stat.S_ISDIR(mode):
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    release.addfile(info)
                else:
                    need(stat.S_ISREG(mode), f"non-file in distribution: {info.name}")
                    info.size = path.stat().st_size
                    info.mode = 0o755 if path.parent == tree / "bin" else 0o644
                    with path.open("rb") as stream:
                        release.addfile(info, stream)


def toolchain(source: Path, epoch: int) -> tuple[dict, dict]:
    go = (source / "go.mod").read_text(encoding="utf-8")
    match = re.search(r"(?m)^toolchain (go[0-9]+\.[0-9]+\.[0-9]+)$", go)
    need(match, "the release revision must pin its Go toolchain")
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GO", "NPM_CONFIG_", "npm_config_", "NODE_"))}
    env.update(GOTOOLCHAIN=match[1], GOENV="off", GOWORK="off", CGO_ENABLED="0",
               TZ="UTC", LC_ALL="C", SOURCE_DATE_EPOCH=str(epoch))
    observed = {"go": run(["go", "env", "GOVERSION"], source, env=env).strip(),
                "node": run(["node", "--version"], source, env=env).strip(),
                "npm": run(["npm", "--version"], source, env=env).strip()}
    need(observed["go"] == match[1], "the running Go toolchain differs from the release pin")
    node = re.search(r"(?m)^FROM .*?node:([0-9]+\.[0-9]+\.[0-9]+)-", (source / "Dockerfile").read_text(encoding="utf-8"))
    need(node and observed["node"] == "v" + node[1], "the running Node version differs from the release Dockerfile pin")
    return env, observed


def checkout(repository: Path, commit: str, work: Path) -> tuple[Path, str]:
    snapshot = work / "source.tar"
    with snapshot.open("xb") as output:
        subprocess.run(["git", "archive", "--format=tar", commit], cwd=repository, stdout=output,
                       check=True, timeout=120)
    source = work / "source"
    source.mkdir()
    with tarfile.open(snapshot, "r:") as archive:
        need(all(m.isfile() or m.isdir() or m.issym() for m in archive),
             "the release source archive contains a hard link or special file")
        archive.extractall(source, filter="data")
    return source, sha_file(snapshot)


def build(repository: Path, reference: str, version: str, output: Path, image: Path | None) -> dict:
    need(valid(VERSION, version) and len(version) <= 64, "version must be a SemVer release or prerelease")
    need(output.parent.is_dir() and not output.exists() and not output.is_symlink(),
         "output must be a new directory under an existing parent")
    commit = revision(repository, reference)
    tree = run(["git", "show", "-s", "--format=%T", commit], repository).strip()
    epoch = int(run(["git", "show", "-s", "--format=%ct", commit], repository).strip())
    support = matrix()
    targets = support["archives"]

    with tempfile.TemporaryDirectory(prefix=".release-", dir=output.parent) as directory:
        work = Path(directory)
        stage = work / "candidate"
        stage.mkdir()
        source, source_digest = checkout(repository, commit, work)
        env, tools = toolchain(source, epoch)
        run(["go", "mod", "download"], source, env=env, capture=False)
        run(["go", "mod", "verify"], source, env=env, capture=False)
        for key in ("NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"):
            config = work / key.lower()
            config.touch()
            env[key] = str(config)
        run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], source / "web", env=env, capture=False)
        run(["npm", "run", "build"], source / "web", env=env, capture=False)
        common = work / "common"
        common.mkdir()
        shutil.copyfile(source / "LICENSE", common / "LICENSE")
        if (source / "NOTICE").is_file():
            shutil.copyfile(source / "NOTICE", common / "NOTICE")
        web = source / "web" / "dist"
        need((web / "index.html").is_file(), "web build did not produce the application entry point")
        shutil.copytree(web, common / "web", symlinks=True)
        skill = source / "skills/infracairn"
        for name in ("SKILL.md", "references", "examples", "agents"):
            item = skill / name
            if item.is_file():
                (common / "skills/infracairn").mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item, common / "skills/infracairn" / name)
            elif item.is_dir():
                shutil.copytree(item, common / "skills/infracairn" / name, symlinks=True)
        need((common / "skills/infracairn/SKILL.md").is_file(), "the release source omits the shipped skill")
        npm_inventory(source, common)

        for target in targets:
            os_name, arch = target.split("-")
            target_env = {**env, "GOOS": os_name, "GOARCH": arch}
            if arch == "amd64":
                target_env["GOAMD64"] = "v1"
            package = work / target
            shutil.copytree(common, package, symlinks=True)
            binary = package / "bin/infracairn"
            binary.parent.mkdir()
            run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                 "-ldflags", "-s -w -X github.com/Excoriate/infracairn/internal/cli.Version=" + version,
                 "-o", str(binary), "./cmd/infracairn"], source, env=target_env, capture=False)
            go_inventory(source, target, target_env, package)
            pack(package, stage / filename(version, target), f"infracairn_{version}_{target}")

        oci = None
        if image is not None:
            candidate_image = stage / filename(version, "oci")
            shutil.copyfile(image, candidate_image)
            oci = inspect_oci(candidate_image, support["oci"], commit, version)
        checksums = {path.name: sha_file(path) for path in sorted(stage.iterdir())}
        checksum_file = stage / "SHA256SUMS"
        checksum_file.write_text("".join(f"{sha}  {name}\n" for name, sha in checksums.items()), encoding="ascii")
        provenance = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": PREDICATE,
            "subject": [{"name": name, "digest": {"sha256": sha}} for name, sha in checksums.items()],
            "predicate": {
                "version": version, "matrix_sha256": sha_file(MATRIX_FILE), "sha256sums_sha256": sha_file(checksum_file),
                "source": {"repository": PREFIX, "revision": commit, "tree": tree, "archive_sha256": source_digest,
                           "source_date_epoch": epoch},
                "tools": tools, "archives": targets, "oci": oci,
            },
        }
        (stage / "provenance.json").write_bytes(json_bytes(provenance))

        need(not output.exists() and not output.is_symlink(), "output directory appeared during the build")
        stage.rename(output)

    return {"version": version, "revision": commit, "candidate": str(output), "artifacts": sorted(checksums)}
