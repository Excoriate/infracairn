import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

from oci_wire import EXECUTABLE, MANIFEST, ROOT, extract_candidate


def tar_bytes(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path, body in files:
            entry = tarfile.TarInfo(path)
            entry.mode = 0o755
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
    return buffer.getvalue()


def fixture(archive, *, shadow=None, corrupt=False):
    binary = bytearray(b"\x7fELF\x02\x01" + bytes(58))
    struct.pack_into("<H", binary, 18, 62)
    binary = bytes(binary)
    entries = []

    def descriptor(raw, kind):
        digest = hashlib.sha256(raw).hexdigest()
        entries.append(("blobs/sha256/" + digest, raw))
        return {"mediaType": kind, "digest": "sha256:" + digest, "size": len(raw)}

    layers = [descriptor(tar_bytes([(EXECUTABLE.as_posix(), binary)]), "layer")]
    if corrupt:
        name, raw = entries[0]
        entries[0] = (name, b"\x01" + raw[1:])
    if shadow is not None:
        layers.append(descriptor(tar_bytes([(shadow, binary + b"replacement")]), "layer"))
    config = descriptor(json.dumps({
        "os": "linux", "architecture": "amd64", "config": {"Entrypoint": ["/" + EXECUTABLE.as_posix()]},
    }).encode(), "config")
    image = descriptor(json.dumps({"schemaVersion": 2, "layers": layers, "config": config}).encode(), MANIFEST)
    image["platform"] = {"os": "linux", "architecture": "amd64"}
    entries.extend((
        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        ("index.json", json.dumps({"schemaVersion": 2, "manifests": [image]}).encode()),
    ))
    data = tar_bytes(entries)
    archive.write_bytes(data)
    return hashlib.sha256(data).hexdigest(), image["digest"], binary


class ExactOCIWire(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.archive = Path(work.name) / "fixture.tar"

    def test_extracts_the_bound_binary(self):
        archive, manifest, binary = fixture(self.archive)
        self.assertEqual(extract_candidate(self.archive, archive, manifest), binary)

    def test_refuses_wrong_archive_and_manifest(self):
        archive, manifest, _ = fixture(self.archive)
        with self.assertRaisesRegex(RuntimeError, "archive SHA-256 differs"):
            extract_candidate(self.archive, "0" * 64, manifest)
        with self.assertRaisesRegex(RuntimeError, "Linux/amd64 OCI manifest differs"):
            extract_candidate(self.archive, archive, "sha256:" + "0" * 64)

    def test_refuses_ambiguous_or_hidden_executable(self):
        for shadow in (EXECUTABLE.as_posix(), "usr/local/bin/.wh.infracairn", "usr/local/.wh.bin",
                       "usr/local/bin/.wh..wh..opq", "usr/local/bin"):
            with self.subTest(shadow=shadow):
                archive, manifest, _ = fixture(self.archive, shadow=shadow)
                with self.assertRaisesRegex(RuntimeError, "ambiguous|obscure|ancestor"):
                    extract_candidate(self.archive, archive, manifest)

    def test_refuses_layer_substitution(self):
        archive, manifest, _ = fixture(self.archive, corrupt=True)
        with self.assertRaisesRegex(RuntimeError, "blob differs from its descriptor"):
            extract_candidate(self.archive, archive, manifest)

    def test_wire_refuses_a_replaced_binary_before_use(self):
        binary = self.archive.parent / "infracairn"
        binary.write_bytes(b"synthetic executable")
        binary.chmod(0o555)
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "integration/run.py"), str(binary),
             "--expected-binary-sha256", "0" * 64],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("registry executable differs from the verified artifact", result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
