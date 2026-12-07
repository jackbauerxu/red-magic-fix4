"""Exercise the recipient's pre-execution check with local, inert attachments."""
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/verify_handoff.py"


def checksum(data):
    return hashlib.sha256(data).hexdigest()


class HandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.delivery = Path(temporary.name) / "delivery"
        self.delivery.mkdir()
        self.parent = Path(temporary.name) / "work"
        self.parent.mkdir()
        self.archive = self.delivery / "Red-Magic.zip"
        self.receipt = self.delivery / "Red-Magic-Verification.json"

    def package(self, *, entries=(), contents=b"original", manifest=None):
        if manifest is None:
            manifest = (checksum(b"original") + "  example.txt\n").encode()
        with warnings.catch_warnings(), zipfile.ZipFile(self.archive, "w") as bundle:
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            bundle.writestr("red-magic/example.txt", contents)
            bundle.writestr("red-magic/SHA256SUMS", manifest)
            for entry, data in entries:
                bundle.writestr(entry, data)
        self.record(self.archive)

    def record(self, *files):
        rows = [{"name": file.name, "bytes": file.stat().st_size, "sha256": checksum(file.read_bytes())}
                for file in files]
        self.receipt.write_text(json.dumps({"files": rows}))

    def check(self, success):
        result = subprocess.run([sys.executable, "-I", str(CHECKER), "--delivery", str(self.delivery),
                                 "--work-parent", str(self.parent)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr + result.stdout)
        reply = json.loads(result.stdout)
        if success:
            self.assertEqual(reply["status"], "verified")
        else:
            self.assertEqual((reply["status"], reply["reason"]), ("blocked", "package_verification_failed"))
            self.assertTrue(reply["detail"])
            self.assertEqual(list(self.parent.iterdir()), [])
        return reply

    def test_valid_package_and_optional_installer_are_reported_without_execution(self):
        self.package()
        installer = self.delivery / "Red-Magic-Setup.run"
        installer.write_text("inert installer fixture")
        self.record(self.archive, installer)
        reply = self.check(True)
        source = Path(reply["source"])
        self.assertEqual(source.parent.parent, self.parent)
        self.assertEqual(stat.S_IMODE(source.parent.stat().st_mode), 0o700)
        self.assertEqual((source / "example.txt").read_bytes(), b"original")
        self.assertEqual(reply["files"], json.loads(self.receipt.read_text())["files"])
        self.assertNotEqual(self.check(True)["source"], reply["source"])

    def test_delivery_record_is_unique_and_matches_exact_bytes(self):
        for kind in ("missing-receipt", "malformed", "missing-record", "duplicate", "wrong-length",
                     "invalid-length", "inconsistent-length", "wrong-digest", "unlisted-installer"):
            with self.subTest(kind=kind):
                self.package()
                row = json.loads(self.receipt.read_text())["files"][0]
                if kind == "missing-receipt":
                    self.receipt.unlink()
                elif kind == "malformed":
                    self.receipt.write_text("[]")
                elif kind == "unlisted-installer":
                    (self.delivery / "Red-Magic-Setup.run").touch()
                else:
                    rows = [row]
                    if kind == "missing-record":
                        rows = []
                    elif kind == "duplicate":
                        rows.append(row)
                    elif kind == "wrong-length":
                        row["bytes"] += 1
                    elif kind == "inconsistent-length":
                        row["size"] = 0
                    elif kind == "invalid-length":
                        row["bytes"] = True
                    else:
                        row["sha256"] = "0" * 64
                    self.receipt.write_text(json.dumps({"files": rows}))
                self.check(False)

    def test_installer_digest_is_checked_and_ambiguous_json_is_rejected(self):
        self.package()
        installer = self.delivery / "Red-Magic-Setup.run"
        installer.write_bytes(b"one")
        self.record(self.archive, installer)
        installer.write_bytes(b"two")
        self.assertIn(installer.name, self.check(False)["detail"])
        self.receipt.write_text('{"files": [], "files": []}')
        self.assertIn("重复字段", self.check(False)["detail"])

    def test_plain_file_inputs_required(self):
        self.package()
        self.archive.rename(self.delivery / "other")
        self.archive.symlink_to("other")
        self.check(False)
        self.archive.unlink()
        self.package()
        (self.delivery / "Red-Magic-Setup.run").symlink_to("missing")
        self.check(False)

    def test_rejects_ambiguous_names_types_and_hierarchies(self):
        link = zipfile.ZipInfo("red-magic/linked")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        pipe = zipfile.ZipInfo("red-magic/pipe")
        pipe.external_attr = stat.S_IFIFO << 16
        for entry in ("/example", "../example", "other/example", "red-magic/../example",
                      "red-magic//example", "red-magic/./example", "red-magic/a\\b",
                      "red-magic/example.txt", "red-magic/example.txt/child", link, pipe):
            with self.subTest(entry=str(entry)):
                self.package(entries=[(entry, b"inert")])
                self.assertIn("ZIP", self.check(False)["detail"])

    def test_inner_inventory_covers_exact_file_set_and_digests(self):
        digest = checksum(b"original")
        for manifest in (b"", b"malformed\n", f"{digest}  example.txt\n{digest}  example.txt\n".encode(),
                         f"{digest}  absent\n".encode(), f"{digest}  SHA256SUMS\n".encode(),
                         f"{checksum(b'other')}  example.txt\n".encode()):
            with self.subTest(manifest=manifest):
                self.package(manifest=manifest)
                self.check(False)
        self.package(entries=[("red-magic/unlisted", b"extra")])
        self.check(False)

    def test_tracked_source_package_matches_checked_in_inventory(self):
        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "red-magic"], cwd=ROOT)
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for name in tracked.decode().split("\0")[:-1]:
                bundle.write(ROOT / name, name)
        self.record(self.archive)
        reply = self.check(True)
        source = Path(reply["source"])
        self.assertEqual((source / "SHA256SUMS").read_bytes(), (ROOT / "red-magic/SHA256SUMS").read_bytes())
        self.assertNotEqual((source / "bootstrap.sh").stat().st_mode & 0o100, 0)


if __name__ == "__main__":
    unittest.main()
