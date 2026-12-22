#!/usr/bin/env python3
"""Offline tests of the candidate resolver; no package install or TPM."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

RESOLVER = Path(__file__).with_name("resolve-release-pin.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


class QualificationAdmission(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = self.root / "release-provenance.json"
        self.candidate = self.root / "qualification-candidate.json"
        self.version = "0.1.0-7.1"
        self.archive = self.root / f"omafaze-disk-integration-{self.version}-x86_64.pkg.tar.zst"
        self.predecessor, self.recovery = "2" * 64, "3" * 64
        self.old_disk, self.new_disk = digest(b"old"), digest(b"new")
        self.files = {
            ".BUILDINFO": f"pkgver = {self.version}\npkgbuild_sha256sum = {'4' * 64}\n".encode(),
            "usr/bin/omafaze-coordinator": b"coordinator",
            "usr/bin/omafaze-disk": b"new",
        }
        self.write_archive()
        self.old_archive = self.root / "omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst"
        self.old_archive.write_bytes(b"prior qualified archive")
        self.qualified = {
            "components": {"disk": self.old_disk},
            "regular_file_sha256": {name: digest(data) for name, data in self.files.items()},
            "package": {"file": self.old_archive.name, "sha256": digest(self.old_archive.read_bytes())},
        }
        self.write_manifest()
        self.record = {
            "schema_version": 1,
            "status": "qualification-only",
            "source_commit": "5" * 40,
            "baseline_archive_sha256": self.qualified["package"]["sha256"],
            "predecessor_uki_sha256": self.predecessor,
            "recovery_uki_sha256": self.recovery,
            "package": {
                "file": self.archive.name, "sha256": digest(self.archive.read_bytes()),
                "version": self.version, "pkgbuild_sha256": "4" * 64,
                "inventory_sha256": self.inventory(),
            },
            "offline_evidence": {
                "gate": "fixture", "passed_assertions": 1, "install_log_sha256": "6" * 64,
            },
            "regular_file_sha256": {name: digest(data) for name, data in self.files.items()},
        }
        self.auth = self.approve_fixture_record()

    def write_manifest(self):
        self.manifest.write_text(json.dumps({
            "qualified_release": self.qualified,
            "components": {"disk": self.new_disk},  # historical non-authority
        }))

    def write_archive(self):
        with tarfile.open(self.archive, "w") as tar:
            for name, data in self.files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    def inventory(self):
        return digest(subprocess.check_output(["bsdtar", "-tf", str(self.archive)]))

    def approve_fixture_record(self):
        self.candidate.write_text(json.dumps(self.record))
        return digest(self.candidate.read_bytes())

    def resolve(self, *options):
        return subprocess.run(
            [sys.executable, str(RESOLVER), "--manifest", str(self.manifest), *options],
            capture_output=True, text=True, check=False,
        )

    def qualify(self, *options, auth=None, predecessor=None):
        return self.resolve(
            "--qualification-admission", self.auth if auth is None else auth,
            "--predecessor", self.predecessor if predecessor is None else predecessor,
            "--archive-dir", str(self.root), *options,
        )

    def refused(self, process, message):
        self.assertNotEqual(process.returncode, 0, process.stdout)
        self.assertIn(message, process.stderr)

    def test_normal_mode_keeps_only_qualified_release(self):
        trusted = self.resolve("--archive-dir", str(self.root), "--actual-sha256", self.old_disk)
        self.assertEqual(trusted.returncode, 0, trusted.stderr)
        self.assertEqual(trusted.stdout.strip(), self.old_disk)
        self.refused(self.resolve("--env-pin", self.new_disk), "conflicts with canonical")
        self.refused(self.resolve("--predecessor", self.predecessor), "explicit candidate admission")

    def test_admission_and_failure_cannot_promote(self):
        before = self.manifest.read_bytes()
        self.refused(self.qualify(auth="0" * 64), "explicit qualification approval")
        admitted = self.qualify("--actual-sha256", self.new_disk, "--recovery", self.recovery)
        self.assertEqual(admitted.returncode, 0, admitted.stderr)
        self.assertEqual(admitted.stdout.strip(), self.new_disk)
        self.refused(self.qualify("--env-pin", self.old_disk), "pin conflicts")
        self.refused(self.qualify("--actual-sha256", "7" * 64), "pin conflicts")
        self.refused(self.qualify("--actual-sha256", self.old_disk), "pin conflicts")
        self.assertEqual(before, self.manifest.read_bytes())
        self.assertEqual(self.resolve().stdout.strip(), self.old_disk)

    def test_predecessor_and_recovery_are_separately_bound(self):
        self.refused(self.qualify(predecessor="9" * 64), "predecessor UKI mismatch")
        self.refused(self.qualify("--recovery", "9" * 64), "recovery UKI mismatch")
        self.qualified["package"]["sha256"] = "9" * 64
        self.write_manifest()
        self.refused(self.qualify(), "current qualified release")

    def test_tampered_archive_inventory_and_member_are_refused(self):
        self.files["usr/bin/omafaze-coordinator"] = b"substitute"
        self.write_archive()
        self.refused(self.qualify(), "archive SHA-256 mismatch")
        self.record["package"]["sha256"] = digest(self.archive.read_bytes())
        self.refused(self.qualify(auth=self.approve_fixture_record()), "archive member mismatch")
        self.record["package"]["inventory_sha256"] = "9" * 64
        self.refused(self.qualify(auth=self.approve_fixture_record()), "archive inventory mismatch")

    def test_record_status_and_duplicate_fields_are_refused(self):
        self.record["status"] = "qualified"
        self.refused(self.qualify(auth=self.approve_fixture_record()), "does not authorize qualification")
        self.manifest.write_text('{"qualified_release":{}, "qualified_release":{}}')
        self.refused(self.resolve(), "duplicate provenance field")

    def transition_files(self):
        """Candidate archive drops the coordinator and adds two private files."""
        del self.files["usr/bin/omafaze-coordinator"]
        self.files["usr/lib/omafaze-disk/new.conf"] = b"new config"
        self.files["usr/lib/omafaze-disk/extra.py"] = b"# extra"
        self.write_archive()
        self.record["package"]["sha256"] = digest(self.archive.read_bytes())
        self.record["package"]["inventory_sha256"] = self.inventory()
        self.record["regular_file_sha256"] = {
            name: digest(data) for name, data in self.files.items()
        }

    def test_layout_mismatch_without_inventory_delta_still_refused(self):
        self.transition_files()
        self.refused(self.qualify(auth=self.approve_fixture_record()),
                     "archive inventory mismatch")
        self.record["inventory_delta"] = {"removed": [], "added": []}
        self.refused(self.qualify(auth=self.approve_fixture_record()),
                     "archive inventory mismatch")

    def test_valid_inventory_delta_transition_passes(self):
        self.transition_files()
        self.record["inventory_delta"] = {
            "removed": ["usr/bin/omafaze-coordinator"],
            "added": ["usr/lib/omafaze-disk/extra.py", "usr/lib/omafaze-disk/new.conf"],
        }
        admitted = self.qualify(auth=self.approve_fixture_record())
        self.assertEqual(admitted.returncode, 0, admitted.stderr)
        self.assertEqual(admitted.stdout.strip(), self.new_disk)

    def test_bad_inventory_delta_refused(self):
        self.transition_files()
        valid_added = ["usr/lib/omafaze-disk/extra.py", "usr/lib/omafaze-disk/new.conf"]
        bad_deltas = [
            {"removed": [], "added": valid_added},
            {"removed": ["usr/bin/omafaze-coordinator"]},
            {"removed": ["usr/bin/omafaze-coordinator"], "added": valid_added, "extra": []},
            {"removed": ["usr/bin/omafaze-coordinator"], "added": [valid_added[0], valid_added[0]]},
            {"removed": ["usr/bin/omafaze-coordinator"], "added": list(reversed(valid_added))},
            {"removed": ["usr/bin/omafaze-coordinator"], "added": ["../evil", *valid_added]},
            {"removed": ["usr/bin/omafaze-coordinator"],
             "added": ["usr/lib/omafaze-disk/../evil", *valid_added]},
            {"removed": ["usr/bin/omafaze-coordinator"],
             "added": ["/usr/lib/omafaze-disk/extra.py", valid_added[1]]},
            {"removed": ["usr/bin/omafaze-coordinator"], "added": ["", *valid_added]},
            {"removed": ["usr/bin/omafaze-coordinator"],
             "added": ["usr/lib/omafaze-disk/./extra.py", valid_added[1]]},
            {"removed": ["usr/bin/nonexistent"], "added": valid_added},
            {"removed": ["usr/bin/omafaze-coordinator"],
             "added": ["usr/bin/omafaze-disk", *valid_added]},
            {"removed": ["usr/bin/omafaze-coordinator"],
             "added": ["usr/bin/omafaze-coordinator", *valid_added]},
            {"removed": "usr/bin/omafaze-coordinator", "added": valid_added},
            None,
        ]
        for delta in bad_deltas:
            with self.subTest(delta=delta):
                self.record["inventory_delta"] = delta
                self.refused(self.qualify(auth=self.approve_fixture_record()),
                             "archive inventory mismatch")


if __name__ == "__main__":
    unittest.main()
