#!/usr/bin/env python3
"""Run the production assembly CLI against isolated boot and TPM observations.

The real producer, signer and predecessor-envelope verification run. The
physical boot collector, candidate verifier and Rust live validator are
fixture interfaces; their real validation suites are separate.
"""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


sys.dont_write_bytecode = True
scripts = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("builder", scripts / "native-production-bundle.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data))


def run():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        var = root / "var"
        state = var / "omafaze-disk"
        issuer = state / "issuer"
        pending = state / "pending-candidate"
        esp = root / "boot"
        sysfs = root / "sys"
        cmds = root / "scripts"
        packages = root / "packaging/arch/production"
        for path in (
            issuer, pending, state / "keys", state / "enrollment", state / "issuer-approval",
            esp / "EFI/Linux", esp / "approval", esp / "loader", sysfs / "class/dmi/id",
            sysfs / "kernel/security/tpm0", root / "devices", cmds, packages,
        ):
            path.mkdir(parents=True, exist_ok=True)
        for name in (
            "g4-assemble-production-successor.sh", "native-production-bundle.py",
            "verify-predecessor-envelope.py", "g2-approval-signer.py", "resolve-release-pin.py",
            "archive-home.sh",
        ):
            shutil.copyfile(scripts / name, cmds / name)

        def tool(path, body):
            path.write_text("#!/usr/bin/bash\nset -euo pipefail\n" + body + "\n")
            path.chmod(0o700)

        tool(cmds / "g3-early-unlock-evidence.sh", r"""
cmp /fixture/observed-boot /proc/sys/kernel/random/boot_id
cmp /fixture/live-anchor /fixture/ledger-anchor
cmp /fixture/live-witness /fixture/ledger-witness
test ! -e /var/lib/omafaze-disk/active/intent.json
jq -e '.state == "idle"' /var/lib/omafaze-disk/issuer/issuer-attempt.json >/dev/null
mkdir -p "$OUT_DIR/raw"
cp /fixture/handoff.json "$OUT_DIR/raw/handoff.json"
printf '{"phase":"idle","anchor_position":"idle","phase_consistent":true}\n' >"$OUT_DIR/raw/rollout-status.json"
""")
        tool(cmds / "g3-verify-candidate.sh", r"""
test -s "$CANDIDATE_DIR/candidate.efi"
if [[ $# == 3 ]]; then
    test "$1" = --qualify-candidate
    test "$(sha256sum /fixture/packaging/arch/production/qualification-candidate.json | cut -d' ' -f1)" = "$2"
    test "$OMAFAZE_ARCHIVE_DIR" = /fixture/packaging/arch/production
    test -f "/boot/EFI/Linux/omafaze-$3.efi"
else
    test "$#" = 0
fi
""")
        tool(root / "coordinator", r"""
test "$1" = validate-bundle
test "$2" = --bundle-dir
test "$4" = --live-check
test -s "$3/intent.json"
test -s "$3/final-policy.sig"
test ! -e "$3/transition-write.sig"
test ! -e /fixture/refuse-after-building
""")
        tool(root / "nvreadpublic", r"""
test "$1" = -T
test "$2" = device:/dev/tpmrm0
printf '  name: 000b'
if [[ $3 == 0x01500141 ]]; then
    printf '33%.0s' {1..32}
else
    printf '44%.0s' {1..32}
fi
printf '\n'
""")
        tool(root / "sbverify", 'test "$1" = --cert && test -s "$3"')
        disk = root / "disk"
        tool(disk, "exit 0")
        old_binary = disk.read_bytes()
        old_archive = packages / "omafaze-disk-integration-0.1.0-7-x86_64.pkg.tar.zst"
        old_archive.write_bytes(b"qualified archive fixture")
        members = {
            ".BUILDINFO": f"pkgver = 0.1.0-7.1\npkgbuild_sha256sum = {'4' * 64}\n".encode(),
            "usr/bin/omafaze-coordinator": (root / "coordinator").read_bytes(),
            "usr/bin/omafaze-disk": old_binary + b"# candidate fixture\n",
        }
        qualified = {
            "components": {"disk": digest(old_binary)},
            "package": {"file": old_archive.name, "sha256": digest(old_archive.read_bytes())},
            "regular_file_sha256": {
                name: digest(old_binary if name == "usr/bin/omafaze-disk" else data)
                for name, data in members.items()
            },
        }
        write_json(packages / "release-provenance.json", {"qualified_release": qualified})
        (sysfs / "class/dmi/id/sys_vendor").write_text("isolated assembly fixture\n")
        (sysfs / "kernel/security/tpm0/binary_bios_measurements").write_bytes(b"measured fixture")
        key = state / "issuer-approval/signer.pem"
        subprocess.run(
            ["python3", cmds / "g2-approval-signer.py", "generate", "--pem", key,
             "--pub", state / "enrollment/signer.pub"], check=True, capture_output=True,
        )
        (issuer / "writer-public.bin").write_bytes(b"fixture public data")
        for name in ("PK.esl", "KEK.esl", "db.esl"):
            (state / "keys" / name).write_bytes(b"fixture ESL")
        (pending / "target-loader.efi").write_bytes(b"fixture loader")
        loader = b"default fixture\n"
        (esp / "loader/loader.conf").write_bytes(loader)
        uuid = "2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab"
        header = bytes(4096)
        (root / "devices" / uuid).write_bytes(header)
        recovery = b"fixture independent recovery"
        fallback = f"omafaze-recovery-{digest(recovery)}.efi"
        (esp / "EFI/Linux" / fallback).write_bytes(recovery)
        (root / "cmdline").write_bytes(f"omafaze.fallback={fallback}\0".encode())
        subprocess.run(
            ["objcopy", "--add-section", f".cmdline={root / 'cmdline'}",
             "/usr/lib/systemd/boot/efi/linuxx64.efi.stub", pending / "candidate.efi"],
            check=True, capture_output=True,
        )
        candidate = digest((pending / "candidate.efi").read_bytes())
        write_json(pending / "prospective-tuple.json", {
            "artifacts_sha256": candidate, "tuple": {"values": [[0x22] * 32] * 4},
        })
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()
        ref = bytes.fromhex(digest(b"omafaze-disk/production/unseal-policy/v1"))
        anchor_name = bytes.fromhex("000b" + "33" * 32)
        root_binding = {"uuid": list(bytes.fromhex(uuid.replace("-", ""))), "slot": 3,
                        "header_sha256": list(bytes.fromhex(digest(header)))}
        enrollment = {
            "anchor": {"index": 0x01500141, "authorization_policy": [5] * 32},
            "witness": {"index": 0x01500142},
            "authorities": {"header_bytes": 4096, "unseal_policy_ref": list(ref),
                            "anchor_policy": {"write_policy_ref": [6] * 32}},
        }
        write_json(issuer / "issuer-enrollment.json", enrollment)
        overrides = {
            "omafaze-coordinator": root / "coordinator",
            "omafaze-disk": disk,
            "tpm2_nvreadpublic": root / "nvreadpublic",
            "sbverify": root / "sbverify",
        }
        usr_bin_shim = root / "usr-bin-shim"
        usr_bin_shim.mkdir()
        for entry in os.scandir("/usr/bin"):
            if entry.name not in overrides:
                (usr_bin_shim / entry.name).symlink_to(f"/usr/.bin-host/{entry.name}")
        for name in overrides:
            (usr_bin_shim / name).touch()
        usr_mounts = ["--tmpfs", "/usr"]
        for entry in sorted(Path("/usr").iterdir()):
            if entry.name == "bin":
                continue
            if entry.is_symlink():
                usr_mounts.extend(["--symlink", os.readlink(entry), f"/usr/{entry.name}"])
            else:
                usr_mounts.extend(["--ro-bind", entry, f"/usr/{entry.name}"])
        usr_mounts.extend([
            "--ro-bind", "/usr/bin", "/usr/.bin-host",
            "--ro-bind", usr_bin_shim, "/usr/bin",
        ])
        command = [
            "bwrap", "--unshare-all", "--die-with-parent", "--uid", "0", "--gid", "0",
            "--clearenv", *usr_mounts,
            "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", root, "/fixture", "--bind", var, "/var/lib", "--dir", "/run",
            "--ro-bind", esp, "/boot", "--ro-bind", sysfs, "/sys",
            "--ro-bind", root / "devices", "/dev/disk/by-uuid",
            *[arg for name, src in overrides.items() for arg in ("--ro-bind", src, f"/usr/bin/{name}")],
            "--setenv", "OMAFAZE_G4_ASSEMBLE_SUCCESSOR", "YES-ASSEMBLE-PRODUCTION-SUCCESSOR",
            "--setenv", "OMAFAZE_ARCHIVE_DIR", "/fixture/packaging/arch/production",
            "/bin/bash", "/fixture/scripts/g4-assemble-production-successor.sh",
        ]

        def baseline(generation):
            predecessor_data = f"fixture finalized UKI at generation {generation}".encode()
            predecessor_sha = digest(predecessor_data)
            (esp / "EFI/Linux" / f"omafaze-{predecessor_sha}.efi").write_bytes(predecessor_data)
            anchor = bytes([generation]) * 32
            witness = bytes([generation + 1]) * 32
            ledger = {"state": "idle", "generation": generation, "nv_debits": 2 + 2 * generation,
                      "anchor": {"name": [0x33] * 32, "value": list(anchor)},
                      "witness": {"name": [0x44] * 32, "value": list(witness)}}
            write_json(issuer / "issuer-attempt.json", ledger)
            write_json(root / "handoff.json", {
                "unlock_anchor": ledger["anchor"], "unlock_tuple": {"values": [[0x11] * 32] * 4},
                "root": root_binding, "boot_id": list(bytes.fromhex(boot_id.strip().replace("-", ""))),
            })
            for kind, value in (("anchor", anchor), ("witness", witness)):
                (root / f"live-{kind}").write_bytes(value)
                (root / f"ledger-{kind}").write_bytes(value)
            (root / "observed-boot").write_text(boot_id)
            write_json(pending / "generation-receipt.json", {
                "candidate_manifest_sha256": candidate,
                "previous_default_entry": f"omafaze-{predecessor_sha}.efi",
            })
            approval = esp / "approval" / f"{anchor.hex()}.bundle"
            approval.write_bytes(builder.encode_bundle(*builder.make_epoch(
                key, anchor, None, [bytes([0x11]) * 32] * 4, bytes.fromhex(predecessor_sha),
                root_binding, 4096, anchor_name, ref,
            )))
            return predecessor_sha, ledger, approval

        def verify(label, predecessor_sha, accepted, reason="", *, admission=None):
            work_name = f"omafaze-g4-successor-{label}"
            flags = [] if admission is None else ["--qualify-candidate", admission]
            result = subprocess.run(
                [*command, *flags, f"/var/lib/{work_name}", predecessor_sha, uuid, digest(disk.read_bytes()),
                 digest(loader), "/fixture/cert"], capture_output=True, text=True, timeout=30,
            )
            if (result.returncode == 0) != accepted or reason not in result.stdout + result.stderr:
                raise AssertionError(f"{label}: {result.stdout}{result.stderr}")
            assert (var / work_name / "bundle").is_dir() == accepted, label
            print(f"PASS {label}")

        first, _, first_approval = baseline(8)
        verify("first-successor", first, True)
        second, ledger, current_approval = baseline(10)
        verify("subsequent-successor", second, True)
        # Packaged install with ARCHIVE_DIR= empty must verify the installed
        # payload without tripping on a stale ~/.local/state/m6-candidate-0.1.0-8.4;
        # an explicit OMAFAZE_ARCHIVE_DIR pointing at that stale dir must still fail.
        pkg_scripts = root / "pkg-install/scripts"
        shutil.copytree(cmds, pkg_scripts)
        stale_dir = root / "stale-home/.local/state/m6-candidate-0.1.0-8.4"
        stale_dir.mkdir(parents=True, exist_ok=True)
        (stale_dir / "omafaze-disk-integration-0.1.0-8.4-x86_64.pkg.tar.zst").write_bytes(b"stale")
        pkg_base = list(command[:-2])
        # Drop OMAFAZE_ARCHIVE_DIR from base env and run packaged layout scripts.
        idx = pkg_base.index("OMAFAZE_ARCHIVE_DIR")
        pkg_base = pkg_base[: idx - 1] + pkg_base[idx + 2 :]
        for label, extra_env, accepted, reason in (
            (
                "packaged-empty-archive-ignores-stale-home",
                ["--setenv", "HOME", "/fixture/stale-home",
                 "--setenv", "OMAFAZE_RELEASE_MANIFEST",
                 "/fixture/packaging/arch/production/release-provenance.json"],
                True,
                "",
            ),
            (
                "explicit-stale-archive-fails-closed",
                ["--setenv", "HOME", "/fixture/stale-home",
                 "--setenv", "OMAFAZE_RELEASE_MANIFEST",
                 "/fixture/packaging/arch/production/release-provenance.json",
                 "--setenv", "OMAFAZE_ARCHIVE_DIR",
                 "/fixture/stale-home/.local/state/m6-candidate-0.1.0-8.4"],
                False,
                "qualified archive/provenance verification failed",
            ),
        ):
            work_name = f"omafaze-g4-successor-{label}"
            result = subprocess.run(
                [*pkg_base, *extra_env, "/bin/bash",
                 "/fixture/pkg-install/scripts/g4-assemble-production-successor.sh",
                 f"/var/lib/{work_name}", second, uuid, digest(disk.read_bytes()),
                 digest(loader), "/fixture/cert"],
                capture_output=True, text=True, timeout=30,
            )
            if (result.returncode == 0) != accepted or reason not in result.stdout + result.stderr:
                raise AssertionError(f"{label}: {result.stdout}{result.stderr}")
            assert (var / work_name / "bundle").is_dir() == accepted, label
            print(f"PASS {label}")
        for file, content, label in [
            (root / "observed-boot", b"stale\n", "stale-boot"),
            (root / "live-anchor", bytes(32), "wrong-live-anchor"),
            (root / "live-witness", bytes(32), "wrong-live-witness"),
            (root / "devices" / uuid, bytes([1]) * 4096, "wrong-root-header"),
            (esp / "EFI/Linux" / fallback, b"unrelated recovery image", "wrong-recovery-image"),
            (current_approval, first_approval.read_bytes(), "replayed-approval"),
        ]:
            original = file.read_bytes()
            file.write_bytes(content)
            verify(label, second, False)
            file.write_bytes(original)
        write_json(issuer / "issuer-attempt.json", {**ledger, "state": "pending"})
        verify("non-idle-issuer", second, False)
        write_json(issuer / "issuer-attempt.json", ledger)
        (state / "active").mkdir()
        (state / "active/intent.json").touch()
        verify("unresolved-coordinator", second, False)
        (state / "active/intent.json").unlink()
        receipt = pending / "generation-receipt.json"
        original = json.loads(receipt.read_bytes())
        write_json(receipt, {**original, "candidate_manifest_sha256": "99" * 32})
        verify("candidate-identity-mismatch", second, False, "receipt, bytes and prediction disagree")
        write_json(receipt, original)
        bad_authorities = dict(enrollment["authorities"], unseal_policy_ref=[0] * 32)
        write_json(issuer / "issuer-enrollment.json", {**enrollment, "authorities": bad_authorities})
        verify("wrong-policy-domain", second, False, "wrong unseal policy domain")
        write_json(issuer / "issuer-enrollment.json", enrollment)
        (root / "refuse-after-building").touch()
        verify("interrupted-publication", second, False)
        assert (var / "omafaze-g4-successor-interrupted-publication/.bundle-building/intent.json").is_file()
        (root / "refuse-after-building").unlink()

        archive = packages / "omafaze-disk-integration-0.1.0-7.1-x86_64.pkg.tar.zst"
        with tarfile.open(archive, "w") as output:
            for name, data in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                output.addfile(member, io.BytesIO(data))
        record = packages / "qualification-candidate.json"
        write_json(record, {
            "schema_version": 1, "status": "qualification-only", "source_commit": "4" * 40,
            "baseline_archive_sha256": qualified["package"]["sha256"],
            "predecessor_uki_sha256": second,
            "recovery_uki_sha256": digest(recovery),
            "package": {
                "file": archive.name, "version": "0.1.0-7.1", "sha256": digest(archive.read_bytes()),
                "pkgbuild_sha256": "4" * 64,
                "inventory_sha256": digest(subprocess.check_output(["bsdtar", "-tf", archive])),
            },
            "offline_evidence": {"gate": "fixture", "passed_assertions": 1, "install_log_sha256": "5" * 64},
            "regular_file_sha256": {name: digest(data) for name, data in members.items()},
        })
        admission = digest(record.read_bytes())
        disk.write_bytes(members["usr/bin/omafaze-disk"])
        verify("candidate-unadmitted", second, False, "conflicts with canonical provenance")
        verify("candidate-unapproved-record", second, False, "explicit qualification approval", admission="0" * 64)
        verify("candidate-approved-finalized-successor", second, True, admission=admission)
        assert (var / "omafaze-g4-successor-candidate-approved-finalized-successor"
                / "qualification-record.sha256").read_text().strip() == admission
        (root / "coordinator").write_bytes(b"wrong installed executable")
        verify("candidate-mixed-installed-release", second, False, "installed payload mismatch", admission=admission)
        (root / "coordinator").write_bytes(members["usr/bin/omafaze-coordinator"])
        verify("candidate-wrong-predecessor", first, False, "predecessor UKI mismatch", admission=admission)
        (root / "refuse-after-building").touch()
        verify("candidate-failed-qualification", second, False, admission=admission)
        assert not (var / "omafaze-g4-successor-candidate-failed-qualification"
                    / "qualification-record.sha256").exists()
        assert json.loads((packages / "release-provenance.json").read_bytes())["qualified_release"] == qualified


if __name__ == "__main__":
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    run()
