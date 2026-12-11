"""A journaled, explicitly invoked GitHub release publisher."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from urllib.parse import urlencode, urlsplit

from build import PREFIX
from common import (
    Refused, exact, filename, json_bytes, local_file, matrix, need, parse_json, read_json, sha_bytes, sha_file, valid,
)
from gate import CHECKSUMS, PROVENANCE, qualify, verify, verify_context, verify_signature


REPO = urlsplit(PREFIX).path.removeprefix("/")
GITHUB = "github.com"
API_ROOT = "https://api.github.com/"
DOWNLOAD_HOSTS = {GITHUB, "release-assets.githubusercontent.com", "objects.githubusercontent.com",
                  "github-releases.githubusercontent.com"}
API_VERSION = "2026-03-10"
COMMIT = re.compile(r"[0-9a-f]{40}")
NONCE = re.compile(r"[0-9a-f]{32}")
STABLE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
JOURNAL = "infracairn.github-publication/v1"


def snapshot(source: Path, destination: Path, expected: set[str]) -> dict[str, dict]:
    destination.mkdir(mode=0o700)
    for name in sorted(expected):
        path = local_file(source, name)
        shutil.copyfile(path, destination / name)
        (destination / name).chmod(0o600)
    return inventory(destination)


def inventory(directory: Path) -> dict[str, dict]:
    return {path.name: {"sha256": sha_file(path), "size": path.stat().st_size} for path in sorted(directory.iterdir())}


def frozen_inputs(candidate: Path, evidence: Path, notes: Path, scratch: Path,
                  policy: dict, repository: Path, reference: str, *, published_only: bool) -> tuple[dict, str]:
    support = matrix()
    statement = read_json(local_file(candidate, PROVENANCE))
    version = statement["predicate"]["version"]
    need(valid(STABLE, version) and len(version) <= 64, "publication requires a final SemVer version")
    files = {filename(version, target) for target in [*support["archives"], "oci"]}
    files.update({CHECKSUMS, CHECKSUMS + ".sig", PROVENANCE, PROVENANCE + ".sig"})
    need({p.name for p in candidate.iterdir()} == files, "candidate directory has missing or unexpected files")
    assets = snapshot(candidate, scratch / "candidate", files)
    evidence_files = {"qualification.json", "qualification.json.sig", "issues-export.json"}
    for profile in support["profiles"]:
        evidence_files.update({profile + ".json", profile + ".json.sig", profile + ".log"})
    dossier = snapshot(evidence, scratch / "evidence", evidence_files)
    if published_only:
        qualified = verify(scratch / "candidate", policy, repository, reference)
        path = scratch / "evidence" / "qualification.json"
        signed = verify_signature("qualification", path, policy["reviewer"])
        verify_context(parse_json(signed, path.name), qualified)
    else:
        qualified = qualify(scratch / "candidate", scratch / "evidence", policy, repository, reference)
    need(qualified["revision"] == reference and qualified["version"] == version, "qualification changed release identity")
    need(notes.is_file() and not notes.is_symlink() and 0 < notes.stat().st_size <= 64 * 1024,
         "provide a regular, nonempty release notes file up to 64 KiB")
    with notes.open("rb") as stream:
        raw = stream.read(64 * 1024 + 1)
    body = raw.decode("utf-8").replace("\r\n", "\n").strip()
    need(body and len(raw) <= 64 * 1024 and "\x00" not in body, "invalid or oversized release notes")
    return {
        "repo": REPO, "revision": reference, "tag": "v" + version, "provenance_sha256": qualified["provenance_sha256"],
        "dossier_sha256": sha_bytes(json_bytes(dossier)), "notes_sha256": sha_bytes(body.encode()),
        "assets": assets,
    }, body


def positive_id(value) -> bool:
    return type(value) is int and value > 0


class GitHub:
    def __init__(self) -> None:
        self.env = os.environ | {"GH_HOST": GITHUB, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
        self.env.pop("GH_REPO", None)
        self.root = "repos/" + REPO
        self.repo_arg = ["--repo", GITHUB + "/" + REPO]

    def run(self, args: list[str], description: str, *, timeout: int = 45) -> bytes:
        try:
            process = subprocess.run(["gh", *args], env=self.env, stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise RemoteFailure(f"GitHub {description} timed out") from error
        if process.returncode:
            raise RemoteFailure(f"GitHub {description} exited with status {process.returncode}")
        return process.stdout

    def api(self, path: str, description: str, *, collection: bool = False,
            method: str = "GET", fields: list[str] | None = None):
        args = ["api", "--hostname", GITHUB, "--method", method, "-H", f"X-GitHub-Api-Version: {API_VERSION}",
                API_ROOT + self.root + path]
        if collection:
            args.extend(["--paginate", "--slurp"])
        raw = self.run([*args, *(fields or [])], description)
        payload = parse_json(raw, description)
        if collection:
            need(isinstance(payload, list) and all(isinstance(page, list) for page in payload),
                 f"invalid paginated GitHub result: {description}")
            objects = [item for page in payload for item in page]
            need(all(isinstance(item, dict) for item in objects), f"invalid GitHub object in {description}")
            return objects
        need(isinstance(payload, dict), f"invalid GitHub result: {description}")
        return payload

    def tag(self, tag: str, revision: str) -> str:
        ref = self.api(f"/git/ref/tags/{tag}", "tag lookup")
        need(ref.get("ref") == "refs/tags/" + tag, "hosted Git tag does not match the requested release")
        item = ref["object"]
        reference = item["sha"]
        for _ in range(8):
            digest, kind = item["sha"], item["type"]
            need(valid(COMMIT, digest) and kind in ("tag", "commit"), "unsupported GitHub tag object")
            if kind == "commit":
                need(digest == revision, "hosted Git tag does not point to the qualified revision")
                return reference
            tagged = self.api(f"/git/tags/{digest}", "annotated tag lookup")
            need(tagged.get("sha") == digest, "GitHub returned a different annotated tag")
            item = tagged["object"]
        need(False, "GitHub annotated tag chain is too deep")
        raise AssertionError("unreachable")

    def verify_ci(self, commit: str, branch: str, repository_id: int) -> None:
        query = urlencode({"head_sha": commit, "branch": branch, "event": "push", "per_page": 50})
        runs = self.api("/actions/workflows/ci.yml/runs?" + query, "CI workflow lookup")["workflow_runs"]
        need(isinstance(runs, list) and runs, "no hosted CI push run for the qualified revision")
        need(all(isinstance(run, dict) and positive_id(run.get("run_number")) and positive_id(run.get("id"))
                 for run in runs), "malformed hosted CI run")
        latest = max(runs, key=lambda run: run["run_number"])
        need(latest.get("head_sha") == commit and latest.get("head_branch") == branch and latest.get("event") == "push" and
             latest.get("repository", {}).get("id") == repository_id and
             latest.get("head_repository", {}).get("id") == repository_id and
             latest.get("status") == "completed" and latest.get("conclusion") == "success",
             "latest hosted CI push run did not succeed on the qualified revision")
        run_id = latest["id"]
        jobs = self.api(f"/actions/runs/{run_id}/jobs?filter=latest&per_page=100", "required CI job lookup")["jobs"]
        need(isinstance(jobs, list) and all(isinstance(job, dict) for job in jobs), "invalid hosted CI jobs")
        required = [job for job in jobs if job.get("name") == "CI required"]
        need(len(required) == 1 and required[0].get("head_sha") == commit and required[0].get("run_id") == run_id and
             required[0].get("status") == "completed" and required[0].get("conclusion") == "success",
             "hosted CI required aggregate did not succeed on the qualified revision")

    def require_immutable(self) -> None:
        config = self.api("/immutable-releases", "release immutability lookup")
        need(config.get("enabled") is True, "enable immutable releases before stable publication")

    def public_repository(self) -> dict:
        repository = self.api("", "repository lookup")
        need(repository.get("full_name") == REPO and repository.get("html_url") == PREFIX and
             repository.get("archived") is False and repository.get("disabled") is False and
             positive_id(repository.get("id")) and isinstance(repository.get("default_branch"), str) and
             repository["default_branch"], "GitHub did not confirm the intended active repository")
        need(repository.get("private") is False and repository.get("visibility") == "public",
             "GitHub did not confirm public repository visibility")
        return repository

    def preflight(self, identity: dict, *, published_only: bool = False) -> tuple[dict, dict | None]:
        repository = self.public_repository()
        commit = self.api("/commits/" + identity["revision"], "hosted commit lookup")
        need(commit.get("sha") == identity["revision"], "qualified commit is missing from the target repository")
        tag_sha = self.tag(identity["tag"], identity["revision"])
        if not published_only:
            self.require_immutable()
            self.verify_ci(identity["revision"], repository["default_branch"], repository["id"])
        observed = {"repository_id": repository["id"], "default_branch": repository["default_branch"], "tag_sha": tag_sha}
        return identity | observed, self.release_for(identity["tag"])

    def release_for(self, tag: str) -> dict | None:
        releases = self.api("/releases?per_page=100", "release inventory", collection=True)
        selected = [release for release in releases if release.get("tag_name") == tag]
        need(len(selected) <= 1, "GitHub returned ambiguous releases for this tag")
        return selected[0] if selected else None

    def create(self, identity: dict, notes: Path) -> None:
        self.run(["release", "create", identity["tag"], "--draft", "--verify-tag", "--latest=false",
                  "--target", identity["revision"], "--title", "InfraCairn " + identity["tag"],
                  "--notes-file", str(notes), *self.repo_arg], "create draft")

    def asset_inventory(self, release_id: int, expected: dict) -> set[str]:
        assets = self.api(f"/releases/{release_id}/assets?per_page=100", "asset inventory", collection=True)
        accepted = set()
        for asset in assets:
            name = asset.get("name")
            need(isinstance(name, str) and name in expected and name not in accepted,
                 "GitHub returned an unexpected or duplicate release asset")
            wanted = expected[name]
            need(asset.get("state") == "uploaded" and type(asset.get("size")) is int and asset["size"] == wanted["size"] and
                 asset.get("digest") == "sha256:" + wanted["sha256"],
                 f"GitHub asset is incomplete or differs from the qualified bytes: {name}")
            accepted.add(name)
        return accepted

    def upload(self, release_id: int, asset: Path) -> None:
        url = upload_endpoint(release_id) + "?" + urlencode({"name": asset.name})
        self.run(["api", "--hostname", GITHUB, "--method", "POST", "-H", f"X-GitHub-Api-Version: {API_VERSION}",
                  "-H", "Accept: application/vnd.github+json", "-H", "Content-Type: application/octet-stream",
                  "-H", f"Content-Length: {asset.stat().st_size}", "--input", str(asset), url],
                 "upload " + asset.name, timeout=600)

    def promote(self, release_id: int) -> None:
        self.api(f"/releases/{release_id}", "publish draft", method="PATCH",
                 fields=["-F", "draft=false", "-F", "prerelease=false", "-f", "make_latest=legacy"])

    def verify_public(self, tag: str, assets: dict, workspace: Path) -> None:
        directory = workspace / "downloaded"
        directory.mkdir(mode=0o700)
        for name, metadata in sorted(assets.items()):
            path = directory / name
            url = f"{PREFIX}/releases/download/{tag}/{name}"
            anonymous_download(url, path, metadata["size"])
            need(path.stat().st_size == metadata["size"] and sha_file(path) == metadata["sha256"],
                 f"published download differs from the qualified bytes: {name}")


def upload_endpoint(release_id: int) -> str:
    need(positive_id(release_id), "GitHub upload requires the journaled draft ID")
    return f"https://uploads.github.com/repos/{REPO}/releases/{release_id}/assets"


def anonymous_download(url: str, path: Path, size: int) -> None:
    env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}
    for _ in range(6):
        # curl reads the redirect URL from stdin, keeping signed CDN query
        # parameters out of process arguments and diagnostic output.
        target = urlsplit(url)
        need(target.scheme == "https" and target.hostname in DOWNLOAD_HOSTS and target.port in (None, 443) and
             target.username is None and target.password is None and not target.fragment and
             all(33 <= ord(character) <= 126 and character not in ('"', '\\') for character in url),
             "published asset redirect did not use an allowed GitHub HTTPS origin")
        command = ["curl", "--disable", "--silent", "--show-error", "--globoff", "--proto", "=https",
                   "--noproxy", "*", "--connect-timeout", "15", "--max-time", "180", "--max-filesize",
                   str(max(size, 64 * 1024)), "--output", str(path), "--write-out", "%{http_code}\n%{redirect_url}",
                   "--config", "-"]
        try:
            result = subprocess.run(command, input=("url = " + json.dumps(url) + "\n").encode(),
                                    env=env, capture_output=True, timeout=195)
        except subprocess.TimeoutExpired as error:
            raise RemoteFailure(f"anonymous published download timed out: {path.name}") from error
        need(result.returncode == 0, f"anonymous published download failed: {path.name}")
        status, _, redirect = result.stdout.decode("ascii").partition("\n")
        if status == "200":
            need(path.is_file() and not path.is_symlink(), f"anonymous download did not produce: {path.name}")
            return
        need(status in ("301", "302", "303", "307", "308") and bool(redirect),
             f"anonymous published download refused: {path.name} (HTTP {status})")
        url = redirect
    need(False, f"too many redirects for published asset: {path.name}")


class RemoteFailure(Refused):
    """The provider did not establish the requested observation or effect."""


def require_private_directory(path: Path) -> None:
    details = path.stat()
    need(stat.S_ISDIR(details.st_mode) and details.st_uid == os.geteuid() and details.st_mode & 0o077 == 0,
         "publication journal requires an owner-only directory owned by the current user")


def private_path(path: Path, candidate: Path, evidence: Path) -> Path:
    need(path.name not in ("", ".", ".."), "invalid publication journal location")
    resolved = path.parent.resolve(strict=True) / path.name
    need(not resolved.is_relative_to(candidate.resolve()) and not resolved.is_relative_to(evidence.resolve()),
         "publication journal must be outside the candidate and evidence directories")
    require_private_directory(resolved.parent)
    return resolved


@contextmanager
def lock(path: Path):
    require_private_directory(path.parent)
    lock_path = path.with_name(path.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(descriptor, "rb") as stream:
        details = os.fstat(stream.fileno())
        need(stat.S_ISREG(details.st_mode) and details.st_mode & 0o077 == 0 and
             details.st_uid == os.geteuid() and details.st_nlink == 1, "publication lock must be an owner-only regular file")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise JournalConflict("another publication command is using this journal") from error
        yield


class JournalConflict(Refused):
    """An existing publication state does not establish a safe next write."""


def save(path: Path, state: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".infracairn-publish-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json_bytes(state))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def read_state(path: Path, identity: dict) -> dict | None:
    if not path.exists() and not path.is_symlink():
        return None
    details = path.lstat()
    need(stat.S_ISREG(details.st_mode) and details.st_mode & 0o077 == 0 and
         details.st_uid == os.geteuid() and details.st_nlink == 1, "publication journal must be an owner-only regular file")
    state = read_json(path)
    exact(state, {"schema", "identity", "nonce", "draft_id", "accepted", "pending", "verified"}, "publication journal")
    need(state["schema"] == JOURNAL and state["identity"] == identity and valid(NONCE, state["nonce"]),
         "publication journal belongs to a different candidate, dossier, notes, revision or repository")
    need(state["draft_id"] is None or positive_id(state["draft_id"]), "invalid publication draft ID")
    need(type(state["verified"]) is bool and isinstance(state["accepted"], list) and
         all(isinstance(item, str) and item in identity["assets"] for item in state["accepted"]) and
         len(state["accepted"]) == len(set(state["accepted"])), "invalid accepted publication assets")
    operation = state["pending"]
    if operation is not None:
        exact(operation, {"step", "asset"}, "pending GitHub effect")
        step, asset = operation["step"], operation["asset"]
        need((step == "create" and asset is None and state["draft_id"] is None) or
             (step == "upload" and positive_id(state["draft_id"]) and isinstance(asset, str)
              and asset in identity["assets"] and asset not in state["accepted"]) or
             (step == "promote" and asset is None and positive_id(state["draft_id"]) and
              set(state["accepted"]) == set(identity["assets"])), "invalid pending GitHub effect")
    if state["verified"]:
        need(operation is None and positive_id(state["draft_id"]) and set(state["accepted"]) == set(identity["assets"]),
             "invalid verified GitHub publication record")
    return state


def refresh(github: GitHub, state: dict, release: dict | None, body: str) -> str:
    pending = state["pending"] or {}
    step = pending.get("step")
    if release is None:
        need(state["draft_id"] is None, "the recorded GitHub draft or release is missing")
        need(not pending, "draft creation remains uncertain; inspect GitHub and retain the journal")
        return "missing"
    need(release.get("body") == body and positive_id(release.get("id")) and release.get("prerelease") is False and
         type(release.get("draft")) is bool, "existing GitHub release has a different publication identity")
    release_id = release["id"]
    need(state["draft_id"] == release_id or state["draft_id"] is None and step == "create",
         "GitHub release differs from the recorded draft")
    actual = github.asset_inventory(release_id, state["identity"]["assets"])
    accepted = set(state["accepted"])
    need(accepted <= actual, "a previously verified GitHub asset has disappeared")
    if step == "upload":
        name = pending["asset"]
        need(name in actual, "asset upload remains uncertain; inspect GitHub and retain the journal")
        accepted.add(name)
    need(accepted == actual, "GitHub has assets from outside this publication journal")
    if release["draft"]:
        need(release.get("upload_url") == upload_endpoint(release_id) + "{?name,label}",
             "GitHub draft upload endpoint differs from the journaled release")
        need(step != "promote", "promotion remains uncertain; inspect GitHub and retain the journal")
        need(not state["verified"], "a verified stable release is now a draft")
        outcome = "draft"
    else:
        need((step == "promote" or state["verified"]) and release.get("immutable") is True,
             "existing stable release is outside this journal or is not immutable")
        need(actual == set(state["identity"]["assets"]), "published release has an incomplete asset inventory")
        outcome = "published"
    state["draft_id"] = release_id
    state["accepted"] = sorted(accepted)
    if outcome == "draft":
        state["pending"] = None
    return outcome


def act(path: Path, state: dict, step: str, operation, *, asset: str | None = None) -> None:
    need(state["pending"] is None, "a GitHub write remains unresolved")
    state["pending"] = {"step": step, "asset": asset}
    save(path, state)
    try:
        operation()
    except RemoteFailure as error:
        raise RemoteFailure(f"{error}; effect is uncertain, keep the journal and reconcile with GitHub") from error


def publish(candidate: Path, evidence: Path, policy: dict, repository: Path, reference: str,
            repo: str, notes: Path, journal: Path, *, execute: bool, published_only: bool = False) -> dict:
    need(repo == REPO, f"publication requires explicit --repo {REPO}")
    need(valid(COMMIT, reference), "publication requires the full retained GitHub commit SHA")
    need(not (execute and published_only), "historical readback cannot execute publication")
    journal = private_path(journal.absolute(), candidate, evidence)
    if published_only:
        need(journal.is_file() and not journal.is_symlink(), "historical readback requires the original publication journal")
    with tempfile.TemporaryDirectory(prefix="infracairn-publication-") as directory:
        workspace = Path(directory)
        inputs, release_notes = frozen_inputs(candidate, evidence, notes, workspace, policy, repository, reference,
                                             published_only=published_only)
        with lock(journal) if execute else nullcontext():
            github = GitHub()
            identity, release = github.preflight(inputs, published_only=published_only)
            state = read_state(journal, identity)
            if state is None:
                need(release is None, "an existing GitHub release requires its original publication journal")
                state = {"schema": JOURNAL, "identity": identity, "nonce": secrets.token_hex(16),
                         "draft_id": None, "accepted": [], "pending": None, "verified": False}
            marker = {key: identity[key] for key in ("repo", "revision", "tag", "provenance_sha256", "dossier_sha256")}
            body = release_notes + "\n\n<!-- " + JOURNAL + " " + json.dumps(marker | {"nonce": state["nonce"]},
                                                                                  sort_keys=True, separators=(",", ":")) + " -->"
            outcome = refresh(github, state, release, body)
            result = {"repo": repo, "revision": reference, "tag": identity["tag"],
                      "provenance_sha256": identity["provenance_sha256"], "dossier_sha256": identity["dossier_sha256"],
                      "github_state": outcome, "assets": sorted(identity["assets"])}
            if published_only:
                need(outcome == "published" and state["draft_id"] is not None,
                     "historical readback requires an immutable publication recorded by this journal")
                github.verify_public(identity["tag"], identity["assets"], workspace)
                return result | {"status": "published-readback-verified", "release_id": state["draft_id"],
                                 "url": PREFIX + "/releases/tag/" + identity["tag"]}
            if not execute:
                return result | {"status": "dry-run"}

            notes_copy = workspace / "notes.md"
            notes_copy.write_text(body, encoding="utf-8")
            tag = identity["tag"]

            def observe() -> str:
                outcome = refresh(github, state, github.release_for(tag), body)
                save(journal, state)
                return outcome

            if outcome == "missing":
                act(journal, state, "create", lambda: github.create(identity, notes_copy))
                outcome = observe()
            if outcome == "draft":
                save(journal, state)
                for name in sorted(set(identity["assets"]) - set(state["accepted"])):
                    asset = workspace / "candidate" / name
                    act(journal, state, "upload", lambda: github.upload(state["draft_id"], asset), asset=name)
                    need(observe() == "draft", "GitHub draft changed state during asset upload")
                current = qualify(workspace / "candidate", workspace / "evidence", policy, repository, reference)
                need(current["provenance_sha256"] == identity["provenance_sha256"] and
                     inventory(workspace / "candidate") == identity["assets"] and
                     sha_bytes(json_bytes(inventory(workspace / "evidence"))) == identity["dossier_sha256"],
                     "candidate or qualification dossier changed before promotion")
                checked_identity, checked_release = github.preflight(inputs)
                need(checked_identity == identity, "GitHub repository, branch or tag changed while preparing the draft")
                need(refresh(github, state, checked_release, body) == "draft" and
                     set(state["accepted"]) == set(identity["assets"]),
                     "GitHub draft did not retain all verified assets")
                act(journal, state, "promote", lambda: github.promote(state["draft_id"]))
                outcome = observe()
            need(outcome == "published" and state["draft_id"] is not None, "GitHub did not establish immutable publication")
            need(github.tag(tag, reference) == identity["tag_sha"], "the published tag differs from the checked tag")
            need(github.public_repository()["id"] == identity["repository_id"], "published repository identity changed")
            github.verify_public(tag, identity["assets"], workspace)
            state["verified"] = True
            state["pending"] = None
            save(journal, state)
            return result | {"status": "published-verified", "github_state": outcome,
                             "release_id": state["draft_id"], "url": PREFIX + "/releases/tag/" + tag}
