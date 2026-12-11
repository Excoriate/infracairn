#!/usr/bin/env python3
"""Check this repository's finite TLC models and the declared behavioral controls."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import urllib.request


ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "inputs.lock.json"
TLC_RELEASE = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
MAX_JAR_BYTES = 16 * 1024 * 1024
FINISHED = "Model checking completed. No error has been found."
STATE_SUMMARY = re.compile(
    r"(?m)^(?P<generated>[\d,]+) states generated, (?P<distinct>[\d,]+) distinct states found, "
    r"(?P<queued>[\d,]+) states left on queue\.$"
)
INITIAL_STATES = re.compile(r"Finished computing initial states: ([\d,]+) distinct state")
PROPERTY_LINE = re.compile(r"(?m)^Error: Invariant (\w+) is violated\.$")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_inputs() -> dict[str, bytes]:
    paths = [
        ROOT / "verify.py",
        ROOT / "obligations.toml",
        ROOT / "controls.toml",
        ROOT / "laws.md",
        ROOT / "laws.lock",
        *sorted((ROOT / "models").glob("*.tla")),
        *sorted((ROOT / "models").glob("*.cfg")),
    ]
    if any(path.is_symlink() for path in paths):
        raise ValueError("Verification inputs must be regular files")
    return {path.relative_to(ROOT).as_posix(): path.read_bytes() for path in paths}


def obtain_jar(path: Path, expected_digest: str) -> None:
    supplied = os.environ.get("TLA2TOOLS_JAR")
    if supplied:
        source = Path(supplied)
        if not source.is_absolute():
            raise ValueError("TLA2TOOLS_JAR must be an absolute path")
        with source.open("rb") as stream:
            data = stream.read(MAX_JAR_BYTES + 1)
    else:
        with urllib.request.urlopen(TLC_RELEASE, timeout=30) as stream:
            data = stream.read(MAX_JAR_BYTES + 1)
    if len(data) > MAX_JAR_BYTES or sha256(data) != expected_digest:
        raise ValueError("Untrusted TLC JAR: content does not match the pinned SHA-256")
    path.write_bytes(data)


def read_config_properties(config: str) -> set[str]:
    """Accept the configuration subset used by this project's pinned TLC models."""
    properties: set[str] = set()
    reading = False
    for line in config.splitlines():
        if not line.strip():
            continue
        if line.startswith(("INVARIANTS", "INVARIANT", "PROPERTIES", "PROPERTY")):
            properties.update(line.split()[1:])
            reading = True
        elif reading and line[0].isspace():
            properties.update(line.split())
        else:
            reading = False
    return properties


def result(process: subprocess.CompletedProcess[str], obligation: dict) -> tuple[str, str, str]:
    log = process.stdout
    expected_properties = set(obligation["properties"])
    witness = obligation.get("witness", False)
    proof = PROPERTY_LINE.search(log)
    if process.returncode == 12 and proof and re.search(r"(?m)^State 2:", log):
        property_name = proof[1]
        if property_name not in expected_properties:
            return "tool-error", property_name, "TLC reported an undeclared property"
        if witness:
            return "satisfied", property_name, "finite-model-trace"
        return "violated", property_name, proof[0]
    counts = STATE_SUMMARY.findall(log)
    initial = INITIAL_STATES.search(log)
    if process.returncode == 0 and FINISHED in log and counts and initial:
        generated, distinct, queued = (int(value.replace(",", "")) for value in counts[-1])
        if int(initial[1].replace(",", "")) > 0 and distinct > 0 and queued == 0:
            if witness:
                return "violated", "", "witness unreachable"
            return "satisfied", "", f"finite-model-complete; {distinct} distinct, {generated} generated"
    return "tool-error", "", f"TLC exit {process.returncode} did not establish an outcome"


def run_case(jar: Path, inputs: dict[str, bytes], obligation: dict) -> tuple[str, str, str, str]:
    command = obligation["command"]
    if obligation["cwd"] != "verification/models":
        raise ValueError(f"{obligation['id']}: unexpected working directory")
    if (
        obligation["backend"] != "tlc"
        or command[:1] != ["java"]
        or command[3:9] != ["-cp", "${TLA2TOOLS_JAR}", "tlc2.TLC", "-workers", "1", "-config"]
        or len(command) != 11
        or not command[1].startswith("-XX:")
        or not command[2].startswith("-Xmx")
    ):
        raise ValueError(f"{obligation['id']}: unsupported invocation")
    config, model = command[-2:]
    if any(Path(name).name != name for name in (config, model)):
        raise ValueError(f"{obligation['id']}: only local model and config names are supported")
    actual_properties = read_config_properties(inputs["models/" + config].decode())
    if not actual_properties or actual_properties != set(obligation["properties"]):
        raise ValueError(f"{obligation['id']}: configured properties differ from the obligation")

    with tempfile.TemporaryDirectory(prefix="infracairn-tlc-case-") as directory:
        model_dir = Path(directory)
        for key, data in inputs.items():
            if key.startswith("models/"):
                (model_dir / Path(key).name).write_bytes(data)
        env = os.environ.copy()
        for key in ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"]:
            env.pop(key, None)
        argv = [str(jar) if value == "${TLA2TOOLS_JAR}" else value for value in command]
        try:
            process = subprocess.run(
                argv, cwd=model_dir, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                timeout=obligation["timeout_s"], check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout or b""
            log = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
            return "inconclusive", "", "TLC timed out", log
    return (*result(process, obligation), process.stdout)


def changed_inputs(
    inputs: dict[str, bytes], control: dict, obligation: dict,
) -> dict[str, bytes]:
    changed = inputs.copy()
    model = "models/" + obligation["command"][-1]
    signature = control.get("expect_signature")
    for edit in control["edit"]:
        relative = edit["file"].removeprefix("verification/")
        if relative != model:
            raise ValueError(f"{control['id']}: control edits the model only")
        data = changed[relative].decode()
        needle, replacement = edit["find"], edit["replace"]
        count = edit.get("count", 1)
        if not needle or data.count(needle) != count:
            raise ValueError(f"{control['id']}: control anchor occurrence count changed")
        if signature and re.search(signature, needle + replacement):
            raise ValueError(f"{control['id']}: control would print its own signature")
        changed[relative] = data.replace(needle, replacement).encode()
    return changed


def suite(inputs: dict[str, bytes], jar: Path) -> bool:
    obligations = tomllib.loads(inputs["obligations.toml"].decode())["obligation"]
    controls = tomllib.loads(inputs["controls.toml"].decode())["control"]
    by_id = {obligation["id"]: obligation for obligation in obligations}
    if not obligations or len(by_id) != len(obligations):
        raise ValueError("Missing or repeated obligation id")
    if not controls or len({control["id"] for control in controls}) != len(controls):
        raise ValueError("Missing or repeated control id")

    valid = True
    baselines: dict[str, str] = {}
    for obligation in obligations:
        name = obligation["id"]
        outcome, prop, evidence, log = run_case(jar, inputs, obligation)
        expected_evidence = obligation["required_evidence"]
        passed = outcome == "satisfied" and evidence.split(";")[0] == expected_evidence
        print(f"{'PASS' if passed else 'FAIL'} {name}: {outcome} ({evidence})", flush=True)
        if not passed:
            print(log)
            valid = False
        baselines[name] = log
    if not valid:
        return False

    killed: set[str] = set()
    held: set[str] = set()
    for control in controls:
        name = control["id"]
        obligation = by_id[control["obligation"]]
        outcome, prop, evidence, log = run_case(jar, changed_inputs(inputs, control, obligation), obligation)
        expected = control["expect_outcome"]
        signature = control.get("expect_signature")
        prop_matches = control.get("property", "") == prop or (
            obligation.get("witness", False) and expected == "satisfied"
        )
        if expected == "violated":
            verdict = "FAIL"
            if (
                outcome == "violated" and prop_matches and signature
                and re.search(signature, log + "\n" + evidence)
                and not re.search(signature, baselines[obligation["id"]])
            ):
                verdict = "KILLED"
                killed.add(obligation["id"])
        elif expected == "satisfied":
            verdict = "FAIL"
            if outcome == "satisfied" and evidence.split(";")[0] == obligation["required_evidence"]:
                verdict = "HELD"
                held.add(obligation["id"])
        else:
            raise ValueError(f"{name}: invalid expected outcome")
        print(f"{verdict} {name}: {evidence}", flush=True)
        if verdict == "FAIL":
            print(log)
            valid = False

    missing = {obligation["id"] for obligation in obligations if obligation["required"]} - (killed & held)
    if missing:
        print(f"FAIL required obligations missing a negative control or valid neighbor: {sorted(missing)}")
    return valid and not missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock-inputs", action="store_true", help="propose a reviewed verification-input change")
    args = parser.parse_args()
    inputs = read_inputs()
    hashes = {key: sha256(value) for key, value in inputs.items()}
    if args.lock_inputs:
        LOCK.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Wrote proposed verification input lock; review the model, manifest and controls.")
        return 0
    if json.loads(LOCK.read_bytes()) != hashes:
        raise ValueError("Verification input identity differs from inputs.lock.json")
    if not shutil.which("java"):
        raise ValueError("Java is required for TLC")
    manifest = tomllib.loads(inputs["obligations.toml"].decode())
    expected = {obligation["tool_digests"]["TLA2TOOLS_JAR"] for obligation in manifest["obligation"]}
    if len(expected) != 1:
        raise ValueError("One pinned TLC JAR is required")
    with tempfile.TemporaryDirectory(prefix="infracairn-verification-") as directory:
        jar = Path(directory) / "tla2tools.jar"
        obtain_jar(jar, expected.pop())
        passed = suite(inputs, jar)
    if inputs != read_inputs() or json.loads(LOCK.read_bytes()) != hashes:
        raise ValueError("Verification inputs changed while the suite ran; discard the result and rerun")
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
