"""Exercise the publication CLI and signed gate using a local GitHub CLI double."""
from __future__ import annotations

from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_release
from common import Refused, json_bytes
from gate import trust
from publish import REPO, lock, private_path, publish


FAKE = r'''#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
from urllib.parse import parse_qs, urlsplit

path = Path(os.environ["INFRACAIRN_GITHUB_FIXTURE"])
state = json.loads(path.read_text())
args = sys.argv[1:]
repo = "Excoriate/infracairn"
commit = state["commit"]
tag = "v1.0.0"

def mark(event):
    state["calls"].append(event)
    path.write_text(json.dumps(state))

def emit(data, event):
    mark(event)
    print(json.dumps(data))

def lost(state_key):
    state[state_key] = False
    path.write_text(json.dumps(state))
    raise SystemExit(75)

def required(flag, value):
    assert args[args.index(flag) + 1] == value, flag

assert os.environ["GH_HOST"] == "github.com"
assert os.environ["GH_PROMPT_DISABLED"] == "1"
if args[0] == "api":
    required("--hostname", "github.com")
    endpoint = next(item for item in args if item.startswith("https://"))
    parsed = urlsplit(endpoint)
    assert parsed.path.startswith("/repos/" + repo)
    route = parsed.path[len("/repos/" + repo):]
    query = parse_qs(parsed.query)
    method = args[args.index("--method") + 1]
    if method == "POST":
        assert parsed.netloc == "uploads.github.com"
        assert route == "/releases/17/assets"
        assert "Content-Type: application/octet-stream" in args
        file = Path(args[args.index("--input") + 1])
        name = file.name
        assert query == {"name": [name]}
        data = file.read_bytes()
        assert "Content-Length: " + str(len(data)) in args
        if state.get("replace_draft"):
            state["release"]["id"] = 99
            state["release"]["upload_url"] = state["release"]["upload_url"].replace("/17/", "/99/")
            mark("write:missing-original-draft:17")
            raise SystemExit(75)
        assert state["release"]["draft"] and state["release"]["id"] == 17 and name not in state["assets"]
        if state.get("lose_upload_before"):
            mark("effect:upload:" + name)
            lost("lose_upload_before")
        (path.parent / ("uploaded." + name)).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        state["assets"][name] = {
            "digest": "sha256:" + ("a" * 64 if state.get("wrong_digest") else digest),
            "name": name, "size": len(data), "state": "uploaded",
        }
        mark("effect:upload:" + name)
        if state.get("lose_upload"):
            lost("lose_upload")
    elif method == "PATCH":
        assert parsed.netloc == "api.github.com"
        assert route == "/releases/17"
        assert state["release"]["draft"]
        assert "draft=false" in args and "make_latest=legacy" in args
        state["release"]["draft"] = False
        state["release"]["immutable"] = not state.get("published_mutable")
        emit(state["release"], "effect:promote")
        if state.get("lose_promote"):
            lost("lose_promote")
    elif route == "":
        assert parsed.netloc == "api.github.com"
        private = bool(state.get("private_repo") or state.get("private_after_upload") and state["assets"])
        branch = "moved-branch" if state.get("branch_after_upload") and state["assets"] else "main"
        emit({"id": 4, "full_name": state.get("wrong_repo", repo), "html_url": "https://github.com/" + repo,
              "archived": False, "disabled": False, "default_branch": branch, "private": private,
              "visibility": "private" if private else "public"}, "read:repo")
    elif route == "/immutable-releases":
        disabled = state.get("no_immutable") or state.get("lose_immutable_before_publish") and state["assets"]
        emit({"enabled": not disabled}, "read:immutability")
    elif route == "/commits/" + commit:
        emit({"sha": state.get("wrong_commit", commit)}, "read:commit")
    elif route == "/git/ref/tags/" + tag:
        if state.get("missing_tag"):
            mark("read:tag")
            raise SystemExit(1)
        if state.get("tag_move_after_upload") and state["assets"]:
            obj = {"type": "commit", "sha": "a" * 40}
        elif state.get("annotated_tag"):
            obj = {"type": "tag", "sha": "b" * 40}
        else:
            obj = {"type": "commit", "sha": state.get("wrong_tag", commit)}
        emit({"ref": "refs/tags/" + tag, "object": obj}, "read:tag")
    elif route == "/git/tags/" + "b" * 40:
        emit({"sha": "b" * 40, "object": {"type": "commit", "sha": commit}}, "read:annotated-tag")
    elif route == "/actions/workflows/ci.yml/runs":
        branch = "moved-branch" if state.get("branch_after_upload") and state["assets"] else "main"
        assert query["head_sha"] == [commit] and query["branch"] == [branch] and query["event"] == ["push"]
        run = {"head_sha": commit, "head_branch": branch, "event": "push", "repository": {"id": 4},
               "head_repository": {"id": 4}, "run_number": 10, "id": 9, "status": "completed", "conclusion": "success"}
        emit({"workflow_runs": [run]}, "read:workflow")
    elif route == "/actions/runs/9/jobs":
        conclusion = "failure" if state.get("ci_fails_after_upload") and state["assets"] else state.get("ci", "success")
        emit({"jobs": [{"name": "CI required", "status": "completed", "conclusion": conclusion,
                       "run_id": 9, "head_sha": commit}]}, "read:job")
    elif route == "/releases":
        assert "--paginate" in args and "--slurp" in args
        emit([[state["release"]] if state["release"] else []], "read:release")
    elif route == "/releases/17/assets":
        emit([list(state["assets"].values())], "read:assets")
    else:
        raise AssertionError(route)
else:
    assert args[0] == "release" and args[2] == tag
    required("--repo", "github.com/" + repo)
    operation = args[1]
    if operation == "create":
        assert "--draft" in args and "--verify-tag" in args and state["release"] is None
        required("--target", commit)
        if state.get("lose_create_before"):
            mark("effect:create")
            lost("lose_create_before")
        body = Path(args[args.index("--notes-file") + 1]).read_text()
        state["release"] = {"id": 17, "draft": True, "immutable": False,
                            "tag_name": tag, "prerelease": False, "body": body,
                            "upload_url": state.get("wrong_upload_url",
                                "https://uploads.github.com/repos/" + repo + "/releases/17/assets{?name,label}")}
        mark("effect:create")
        if state.get("lose_create"):
            lost("lose_create")
    else:
        raise AssertionError(operation)
'''

CURL = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shutil
import sys
from urllib.parse import urlsplit

path = Path(sys.argv[0]).resolve().parent.parent / "github.json"
state = json.loads(path.read_text())
args = sys.argv[1:]
assert args[0] == "--disable"
assert args[args.index("--proto") + 1] == "=https"
assert args[args.index("--noproxy") + 1] == "*"
assert "--location" not in args and "-H" not in args and "--header" not in args
assert not any("TOKEN" in key or "PROXY" in key for key in os.environ)
assert args[-2:] == ["--config", "-"]
line = sys.stdin.read()
assert line.startswith("url = ")
url = urlsplit(json.loads(line.removeprefix("url = ")))
name = url.path.rsplit("/", 1)[-1]
target = Path(args[args.index("--output") + 1])
assert state["release"]["draft"] is False
assert url.scheme == "https"
if url.hostname == "github.com":
    assert url.path == "/Excoriate/infracairn/releases/download/v1.0.0/" + name
    state["calls"].append("read:public-url")
    if state.get("deny_anonymous"):
        print("404")
    elif state.get("bad_redirect"):
        print("302\nhttps://second-domain.example/" + name, end="")
    else:
        print("302\nhttps://release-assets.githubusercontent.com/opaque/" + name + "?fixture=public", end="")
else:
    assert url.hostname == "release-assets.githubusercontent.com"
    state["calls"].append("read:download")
    shutil.copyfile(path.parent / ("uploaded." + name), target)
    if state.get("wrong_download"):
        target.write_bytes(b"wrong public artifact")
    print("200")
path.write_text(json.dumps(state))
'''


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.fixture = test_release.ReleaseGateTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.notes = self.fixture.root / "notes.md"
        self.notes.write_text("# Fixture release\n")
        self.journal = self.fixture.root / "journal.json"
        self.fake = self.fixture.root / "github.json"
        self.fake.write_bytes(json_bytes({"commit": self.fixture.commit, "release": None, "assets": {}, "calls": []}))
        path = self.fixture.root / "bin"
        path.mkdir()
        (path / "gh").write_text(FAKE)
        (path / "gh").chmod(0o700)
        (path / "curl").write_text(CURL)
        (path / "curl").chmod(0o700)
        self.env = {key: value for key, value in os.environ.items()
                    if key not in {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}}
        self.env.update(PATH=str(path) + os.pathsep + os.environ["PATH"], INFRACAIRN_GITHUB_FIXTURE=str(self.fake),
                        GH_TOKEN="synthetic-fixture-token-not-used-for-public-downloads")

    def configure(self, **updates):
        state = self.remote()
        self.fake.write_bytes(json_bytes(state | updates))

    def remote(self):
        return json.loads(self.fake.read_bytes())

    def effects(self):
        return [call for call in self.remote()["calls"] if call.startswith("effect:")]

    def command(self, execute: bool, error: str | None = None, *, repo: str = REPO, revision: str | None = None,
                published_only: bool = False):
        arguments = [sys.executable, str(test_release.SCRIPT), "publish",
                     "--repo", repo, "--repository", str(self.fixture.repo),
                     "--revision", revision or self.fixture.commit, "--candidate", str(self.fixture.candidate),
                     "--evidence", str(self.fixture.evidence), "--trust", str(self.fixture.trust),
                     "--notes-file", str(self.notes), "--journal", str(self.journal)]
        if execute:
            arguments.append("--execute")
        if published_only:
            arguments.append("--verify-published")
        result = subprocess.run(arguments, check=False, env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=70)
        if error is not None:
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(error, result.stderr)
            self.assertEqual(result.stdout, "")
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def test_default_preflight_is_read_only(self):
        output = self.command(False)
        self.assertEqual(output["status"], "dry-run")
        self.assertEqual(output["github_state"], "missing")
        self.assertEqual(self.effects(), [])
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.journal.with_name("journal.json.lock").exists())

    def test_execute_verifies_immutable_release_and_prevents_repeated_writes(self):
        self.configure(annotated_tag=True)
        output = self.command(True)
        self.assertEqual(output["status"], "published-verified")
        self.assertEqual(output["release_id"], 17)
        effects = ["effect:create", *("effect:upload:" + asset for asset in output["assets"]), "effect:promote"]
        self.assertEqual(self.effects(), effects)
        self.assertIn("read:annotated-tag", self.remote()["calls"])
        self.assertEqual(self.command(True), output)
        self.assertEqual(self.effects(), effects)
        self.assertEqual(self.remote()["calls"].count("read:download"), 2 * len(output["assets"]))

    def test_missing_azure_profile_stops_before_github(self):
        self.fixture.qualification["receipts"].pop("kubernetes-postgres-azure-blob")
        self.fixture.write_qualification()
        self.command(True, "qualification profile inventory")
        self.assertEqual(self.remote()["calls"], [])

    def test_failed_signed_check_stops_before_github(self):
        self.fixture.change_receipt("web-user-journeys", lambda record: record["checks"]["keyboard"].update(result="fail"))
        self.command(True, "check failed or was skipped")
        self.assertEqual(self.remote()["calls"], [])

    def test_stale_signed_receipt_stops_before_github(self):
        self.fixture.change_receipt("archive-darwin-arm64", lambda record: record.update(observed_at="2024-01-01T00:00:00Z"))
        self.command(True, "observation time is stale")
        self.assertEqual(self.remote()["calls"], [])

    def test_wrong_repository_and_mutable_revision_refused_before_github(self):
        self.command(True, "publication requires explicit --repo", repo="other/infracairn")
        self.command(True, "full retained GitHub commit SHA", revision="HEAD")
        self.assertEqual(self.remote()["calls"], [])

    def test_wrong_remote_identity_ci_tag_or_immutability_never_mutates(self):
        cases = [
            ({"wrong_repo": "moved/infracairn"}, "intended active repository"),
            ({"wrong_commit": "a" * 40}, "qualified commit is missing"),
            ({"wrong_tag": "a" * 40}, "does not point to the qualified revision"),
            ({"missing_tag": True}, "GitHub tag lookup exited"),
            ({"ci": "failure"}, "required aggregate did not succeed"),
            ({"no_immutable": True}, "enable immutable releases"),
            ({"private_repo": True}, "public repository visibility"),
        ]
        for options, message in cases:
            with self.subTest(message=message):
                self.fake.write_bytes(json_bytes({"commit": self.fixture.commit, "release": None,
                                                   "assets": {}, "calls": [], **options}))
                self.command(True, message)
                self.assertEqual(self.effects(), [])
                self.assertFalse(self.journal.exists())

    def test_existing_unowned_stable_release_refuses_all_effects(self):
        self.configure(release={"id": 17, "draft": False, "immutable": True, "tag_name": "v1.0.0",
                                "prerelease": False, "body": "Existing release."})
        self.command(True, "requires its original publication journal")
        self.assertEqual(self.effects(), [])

    def test_lost_draft_response_with_side_effect_reconciles(self):
        self.configure(lose_create=True)
        self.command(True, "effect is uncertain")
        self.assertEqual(self.effects(), ["effect:create"])
        self.assertEqual(json.loads(self.journal.read_bytes())["pending"]["step"], "create")
        self.assertEqual(self.command(True)["status"], "published-verified")
        self.assertEqual(self.effects().count("effect:create"), 1)

    def test_lost_draft_response_without_side_effect_never_retries(self):
        self.configure(lose_create_before=True)
        self.command(True, "effect is uncertain")
        self.command(True, "draft creation remains uncertain")
        self.assertEqual(self.effects(), ["effect:create"])

    def test_observed_pending_upload_is_not_repeated(self):
        self.configure(lose_upload=True)
        self.command(True, "effect is uncertain")
        pending = json.loads(self.journal.read_bytes())["pending"]
        self.assertEqual(pending["step"], "upload")
        self.assertEqual(self.command(True)["status"], "published-verified")
        self.assertEqual(self.effects().count("effect:upload:" + pending["asset"]), 1)

    def test_missing_pending_upload_is_not_repeated(self):
        self.configure(lose_upload_before=True)
        self.command(True, "effect is uncertain")
        self.command(True, "asset upload remains uncertain")
        self.assertEqual(len(self.effects()), 2)
        self.assertEqual(self.effects()[0], "effect:create")

    def test_wrong_draft_digest_stops_promotion(self):
        self.configure(wrong_digest=True)
        self.command(True, "differs from the qualified bytes")
        self.assertEqual(len(self.effects()), 2)
        self.assertNotIn("effect:promote", self.effects())

    def test_immutability_disabled_during_draft_stops_promotion(self):
        self.configure(lose_immutable_before_publish=True)
        self.command(True, "enable immutable releases")
        self.assertNotIn("effect:promote", self.effects())
        self.assertTrue(self.remote()["release"]["draft"])

    def test_moved_tag_stops_promotion(self):
        self.configure(tag_move_after_upload=True)
        self.command(True, "does not point to the qualified revision")
        self.assertNotIn("effect:promote", self.effects())
        self.assertTrue(self.remote()["release"]["draft"])

    def test_wrong_public_download_blocks_success_and_no_promotion_retry(self):
        self.configure(wrong_download=True)
        self.command(True, "published download differs")
        self.assertFalse(json.loads(self.journal.read_bytes())["verified"])
        self.command(True, "published download differs")
        self.assertEqual(self.effects().count("effect:promote"), 1)

    def test_uncertain_promotion_reconciles_without_repeating(self):
        self.configure(lose_promote=True)
        self.command(True, "effect is uncertain")
        self.assertEqual(self.command(True)["status"], "published-verified")
        self.assertEqual(self.effects().count("effect:promote"), 1)

    def test_late_ci_failure_or_visibility_change_blocks_promotion(self):
        for state, error in (
            ({"ci_fails_after_upload": True}, "required aggregate did not succeed"),
            ({"private_after_upload": True}, "public repository visibility"),
            ({"branch_after_upload": True}, "repository, branch or tag changed"),
        ):
            with self.subTest(state=state):
                # Each run gets a new fake remote and private journal.
                self.fake.write_bytes(json_bytes({"commit": self.fixture.commit, "release": None,
                                                   "assets": {}, "calls": [], **state}))
                self.journal = self.fixture.root / (next(iter(state)) + ".json")
                self.command(True, error)
                self.assertNotIn("effect:promote", self.effects())
                self.assertTrue(self.remote()["release"]["draft"])

    def test_upload_endpoint_must_match_the_journaled_draft(self):
        self.configure(wrong_upload_url="https://uploads.github.com/repos/other/infracairn/releases/99/assets{?name,label}")
        self.command(True, "upload endpoint differs from the journaled release")
        self.assertEqual(self.effects(), ["effect:create"])

    def test_replaced_draft_cannot_receive_an_upload(self):
        self.configure(replace_draft=True)
        self.command(True, "effect is uncertain")
        self.assertEqual(self.remote()["release"]["id"], 99)
        self.assertIn("write:missing-original-draft:17", self.remote()["calls"])
        self.assertFalse(self.remote()["assets"])
        self.command(True, "GitHub release differs from the recorded draft")
        self.assertEqual(self.effects(), ["effect:create"])

    def test_anonymous_download_failure_prevents_verified_result(self):
        self.configure(deny_anonymous=True)
        self.command(True, "anonymous published download refused")
        self.assertFalse(json.loads(self.journal.read_bytes())["verified"])
        self.assertEqual(self.effects().count("effect:promote"), 1)

    def test_unapproved_download_redirect_is_not_followed(self):
        self.configure(bad_redirect=True)
        self.command(True, "redirect did not use an allowed GitHub")
        self.assertNotIn("read:download", self.remote()["calls"])
        self.assertFalse(json.loads(self.journal.read_bytes())["verified"])

    def test_journal_requires_a_private_location_outside_inputs(self):
        original = self.journal
        for directory in (self.fixture.candidate, self.fixture.evidence):
            self.journal = directory / "journal.json"
            self.command(True, "outside the candidate and evidence directories")
        self.journal = original
        self.fixture.root.chmod(0o777)
        try:
            self.command(True, "owner-only directory")
            with self.assertRaisesRegex(Refused, "owner-only directory"):
                with lock(original):
                    self.fail("the lock opened under a shared directory")
        finally:
            self.fixture.root.chmod(0o700)
        self.assertEqual(self.remote()["calls"], [])

    def test_second_process_cannot_acquire_the_publication_lock(self):
        path = private_path(self.journal, self.fixture.candidate, self.fixture.evidence)
        with lock(path):
            self.command(True, "another publication command is using this journal")
        self.assertEqual(self.remote()["calls"], [])

    def test_readback_of_recorded_promotion_survives_evidence_expiry(self):
        self.configure(lose_promote=True)
        self.command(True, "effect is uncertain")
        journal = self.journal.read_bytes()
        using = self.fixture

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + timedelta(days=31)

        with patch("gate.datetime", Later), patch.dict(os.environ, self.env, clear=True):
            def action(**options):
                return publish(using.candidate, using.evidence, trust(using.trust), using.repo, using.commit,
                               REPO, self.notes, self.journal, **options)
            with self.assertRaisesRegex(Refused, "qualification review time is stale"):
                action(execute=True)
            out = action(execute=False, published_only=True)

        self.assertEqual(out["status"], "published-readback-verified")
        self.assertEqual(out["release_id"], 17)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.assertEqual(self.effects().count("effect:promote"), 1)

    def test_historical_readback_cannot_resume_a_stale_draft(self):
        self.configure(lose_create=True)
        self.command(True, "effect is uncertain")
        self.command(False, "requires an immutable publication recorded", published_only=True)
        self.assertEqual(self.effects(), ["effect:create"])

    def test_keyed_journal_refuses_new_release_notes(self):
        self.configure(lose_create=True)
        self.command(True, "effect is uncertain")
        self.notes.write_text("# Changed notes\n")
        self.command(True, "publication journal belongs to a different candidate")
        self.assertEqual(self.effects(), ["effect:create"])


if __name__ == "__main__":
    unittest.main()
