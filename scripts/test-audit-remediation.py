#!/usr/bin/env python3
"""Targeted regression tests for audit remediations AUD-03 and AUD-10.

Runs entirely unprivileged in temporary directories; touches no live host
boot, TPM, LUKS, firmware, or package state.
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFY_SRC = ROOT / "scripts" / "verify-build-source.py"
RESOLVE_PIN = ROOT / "scripts" / "resolve-release-pin.py"
G3_SCRIPTS = (
    "g3-verify-candidate.sh",
    "g3-prepare-production-candidate.sh",
    "g3-assemble-production-bundle.sh",
)

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label}: {detail}")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def extract_fallback_block(script_path):
    """Extract the exact qualified-archive fallback block from a g3 script."""
    lines = script_path.read_text().splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith("if [[ ") and "_PROV_MANIFEST" in line and "EXPECTED_DISK_SHA256" in line:
            start = i
            break
    assert start is not None, f"fallback block not found in {script_path}"
    depth = 0
    in_heredoc = False
    block = []
    for line in lines[start:]:
        stripped = line.strip()
        block.append(line)
        if in_heredoc:
            if stripped == "PYEOF":
                in_heredoc = False
            continue
        if "<<'PYEOF'" in line:
            in_heredoc = True
            continue
        if stripped.startswith("if "):
            depth += 1
        if stripped == "fi":
            depth -= 1
            if depth == 0:
                break
    return "\n".join(block)


def make_fake_pkg_tar_zst(dest, disk_bytes):
    """Create a minimal .pkg.tar.zst containing usr/bin/omafaze-disk."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        info = tarfile.TarInfo("usr/bin/omafaze-disk")
        info.size = len(disk_bytes)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(disk_bytes))
    proc = subprocess.run(
        ["zstd", "-q", "-o", str(dest)],
        input=tar_buf.getvalue(),
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    return sha256_bytes(dest.read_bytes())


def test_aud03():
    print("== AUD-03: verify-build-source.py and --verify-source-commit ==")
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        (repo / "Cargo.toml").write_text("[package]\nname='x'\nversion='0.1.0'\n")
        (repo / "Cargo.lock").write_text("")
        (repo / "src").mkdir()
        (repo / "src" / "lib.rs").write_text("pub fn f() {}\n")
        (repo / "examples").mkdir()
        (repo / "examples" / "native-kvm-backend.rs").write_text("fn main() {}\n")
        (repo / "integrations" / "omarchy").mkdir(parents=True)
        (repo / "integrations" / "omarchy" / "omafaze-esp-cleanup").write_text("#!/bin/sh\necho ok\n")
        (repo / "packaging" / "arch" / "production").mkdir(parents=True)
        (repo / "packaging" / "arch" / "production" / "release-provenance.json").write_text("{}\n")
        (repo / "scripts").mkdir()
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("vbs", str(VERIFY_SRC))
        _vbs = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_vbs)
        script_body = b"#!/bin/sh\necho v1\n"
        for _name in _vbs.PACKAGED_SCRIPTS:
            (repo / "scripts" / _name).write_bytes(script_body)
        (repo / "scripts" / "verify-build-source.py").write_bytes(b"#!/usr/bin/env python3\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
        head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

        # 1. Clean tree succeeds and extracts clean archive.
        out_tree = Path(td) / "archived"
        r = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(repo), "--archive-to", str(out_tree)],
            capture_output=True, text=True,
        )
        check("clean tree accepted and archived",
              r.returncode == 0
              and (out_tree / "src" / "lib.rs").is_file()
              and (out_tree / "examples" / "native-kvm-backend.rs").is_file()
              and json.loads(r.stdout)["clean"] is True,
              r.stdout + r.stderr)

        # 2. Uncommitted change to a shipped script fails closed.
        (repo / "scripts" / "archive-home.sh").write_bytes(b"#!/bin/sh\necho dirty\n")
        r_dirty = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(repo), "--archive-to", str(out_tree)],
            capture_output=True, text=True,
        )
        check("dirty shipped file refused",
              r_dirty.returncode != 0 and "uncommitted changes" in r_dirty.stderr,
              r_dirty.stdout + r_dirty.stderr)

        # 3. Revert and check resolve-release-pin.py --verify-source-commit.
        (repo / "scripts" / "archive-home.sh").write_bytes(script_body)
        disk_pin = "a" * 64
        manifest = Path(td) / "manifest.json"
        manifest.write_text(json.dumps({
            "qualified_release": {
                "source_commit": head,
                "components": {"disk": disk_pin},
                "package": {"file": "pkg.tar.zst", "sha256": "b" * 64},
                "regular_file_sha256": {
                    "usr/bin/omafaze-disk": disk_pin,
                    "usr/lib/omafaze-disk/scripts/archive-home.sh": sha256_bytes(script_body),
                },
            }
        }))
        r_ok = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(manifest),
             "--verify-source-commit", "--repo", str(repo)],
            capture_output=True, text=True,
        )
        check("--verify-source-commit accepts matching commit blob",
              r_ok.returncode == 0 and r_ok.stdout.strip() == disk_pin,
              r_ok.stdout + r_ok.stderr)

        # 4. Tampered hash in manifest fails --verify-source-commit.
        bad_manifest = Path(td) / "bad-manifest.json"
        bad_manifest.write_text(json.dumps({
            "qualified_release": {
                "source_commit": head,
                "components": {"disk": disk_pin},
                "package": {"file": "pkg.tar.zst", "sha256": "b" * 64},
                "regular_file_sha256": {
                    "usr/bin/omafaze-disk": disk_pin,
                    "usr/lib/omafaze-disk/scripts/archive-home.sh": "0" * 64,
                },
            }
        }))
        r_bad = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(bad_manifest),
             "--verify-source-commit", "--repo", str(repo)],
            capture_output=True, text=True,
        )
        check("--verify-source-commit rejects mismatched commit blob",
              r_bad.returncode != 0 and "does not match" in r_bad.stderr,
              r_bad.stdout + r_bad.stderr)

        # 4b. Unmapped payload member fails closed.
        unmapped_manifest = Path(td) / "unmapped-manifest.json"
        unmapped_manifest.write_text(json.dumps({
            "qualified_release": {
                "source_commit": head,
                "components": {"disk": disk_pin},
                "package": {"file": "pkg.tar.zst", "sha256": "b" * 64},
                "regular_file_sha256": {
                    "usr/bin/omafaze-disk": disk_pin,
                    "usr/bin/unmapped-script": "0" * 64,
                },
            }
        }))
        r_unmap = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(unmapped_manifest),
             "--verify-source-commit", "--repo", str(repo)],
            capture_output=True, text=True,
        )
        check("--verify-source-commit rejects unmapped payload member",
              r_unmap.returncode != 0 and "unmapped packaged payload member" in r_unmap.stderr,
              r_unmap.stdout + r_unmap.stderr)

        # 5. Missing .git fails closed without --allow-dirty.
        nogit = Path(td) / "nogit"
        nogit.mkdir()
        r_nogit = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(nogit)],
            capture_output=True, text=True,
        )
        check("missing .git refused without --allow-dirty",
              r_nogit.returncode != 0 and "no .git" in r_nogit.stderr,
              r_nogit.stdout + r_nogit.stderr)

        # 6. Historical 0.1.0-8.16 dirty-tree manifest is caught by --verify-source-commit,
        # while promoted clean-source 0.1.0-8.17 passes (when the build commit is present locally).
        prov_all = json.loads((ROOT / "packaging/arch/production/release-provenance.json").read_text())
        def _has_commit(sha):
            return subprocess.run(
                ["git", "-C", str(ROOT), "cat-file", "-e", f"{sha}^{{commit}}"],
                capture_output=True,
            ).returncode == 0

        hist_q = prov_all["qualified_release_0_1_0_8_16_historical"]
        if _has_commit(hist_q["source_commit"]):
            hist_manifest = Path(td) / "hist-8.16-manifest.json"
            hist_manifest.write_text(json.dumps({"qualified_release": hist_q}))
            r_hist = subprocess.run(
                [sys.executable, str(RESOLVE_PIN),
                 "--manifest", str(hist_manifest),
                 "--verify-source-commit", "--repo", str(ROOT)],
                capture_output=True, text=True,
            )
            check("0.1.0-8.16 dirty-tree divergence detected by --verify-source-commit",
                  r_hist.returncode != 0 and "does not match" in r_hist.stderr,
                  r_hist.stdout + r_hist.stderr)
        else:
            print(f"SKIP 0.1.0-8.16 dirty-tree divergence check (commit {hist_q['source_commit'][:8]} absent locally)")

        cur_q = prov_all["qualified_release"]
        check("0.1.0-8.17 provenance marks clean tree and AUD-03 CLOSED",
              cur_q.get("source_tree_clean") is True
              and cur_q.get("audit_status", {}).get("AUD-03") == "CLOSED"
              and cur_q.get("physical_acceptance", {}).get("status") == "passed",
              json.dumps(cur_q.get("audit_status")))
        if _has_commit(cur_q["source_commit"]):
            r_cur = subprocess.run(
                [sys.executable, str(RESOLVE_PIN),
                 "--manifest", str(ROOT / "packaging/arch/production/release-provenance.json"),
                 "--verify-source-commit", "--repo", str(ROOT)],
                capture_output=True, text=True,
            )
            check("0.1.0-8.17 clean-source manifest accepted by --verify-source-commit (AUD-03 CLOSED)",
                  r_cur.returncode == 0
                  and r_cur.stdout.strip() == cur_q["components"]["disk"],
                  r_cur.stdout + r_cur.stderr)
        else:
            print(f"SKIP 0.1.0-8.17 --verify-source-commit check (build commit {cur_q['source_commit'][:8]} absent in mirrored repo)")

        # 7. Hardened manifest reading in verify-build-source.py (symlink, dup keys, oversized).
        sym_manifest = Path(td) / "sym-manifest.json"
        sym_manifest.symlink_to(manifest)
        r_sym_m = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(repo), "--verify-manifest", str(sym_manifest)],
            capture_output=True, text=True,
        )
        check("verify-build-source.py rejects symlinked manifest",
              r_sym_m.returncode != 0 and "unreadable" in r_sym_m.stderr,
              r_sym_m.stdout + r_sym_m.stderr)

        dup_manifest = Path(td) / "dup-manifest.json"
        dup_manifest.write_text('{"qualified_release":{},"qualified_release":{}}')
        r_dup_m = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(repo), "--verify-manifest", str(dup_manifest)],
            capture_output=True, text=True,
        )
        check("verify-build-source.py rejects duplicate JSON keys in manifest",
              r_dup_m.returncode != 0 and "duplicate" in r_dup_m.stderr,
              r_dup_m.stdout + r_dup_m.stderr)

        big_manifest = Path(td) / "big-manifest.json"
        big_manifest.write_bytes(b" " * (1024 * 1024 + 10) + b"{}")
        r_big_m = subprocess.run(
            [sys.executable, str(VERIFY_SRC), "--repo", str(repo), "--verify-manifest", str(big_manifest)],
            capture_output=True, text=True,
        )
        check("verify-build-source.py rejects oversized manifest",
              r_big_m.returncode != 0 and "oversized" in r_big_m.stderr,
              r_big_m.stdout + r_big_m.stderr)

        # 8. resolve-release-pin.py rejects symlinked verify-build-source.py helper.
        fake_scripts = Path(td) / "fake-scripts"
        fake_scripts.mkdir()
        shutil.copy2(RESOLVE_PIN, fake_scripts / "resolve-release-pin.py")
        (fake_scripts / "verify-build-source.py").symlink_to(VERIFY_SRC)
        r_sym_v = subprocess.run(
            [sys.executable, str(fake_scripts / "resolve-release-pin.py"),
             "--manifest", str(manifest), "--verify-source-commit", "--repo", str(repo)],
            capture_output=True, text=True,
        )
        check("resolve-release-pin.py rejects symlinked verify-build-source.py",
              r_sym_v.returncode != 0 and "symlinked" in r_sym_v.stderr,
              r_sym_v.stdout + r_sym_v.stderr)

        # 9. Clean-tree PKGBUILD prepare() succeeds WITHOUT OMAFAZE_ALLOW_DIRTY_BUILD=1.
        pkg_prod = repo / "packaging" / "arch" / "production"
        pkgbuild_src = (ROOT / "packaging" / "arch" / "production" / "PKGBUILD").read_text()
        (pkg_prod / "PKGBUILD").write_text(pkgbuild_src)
        (repo / "scripts" / "verify-build-source.py").write_bytes(VERIFY_SRC.read_bytes())
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add pkgbuild"], check=True)
        clean_srcdir = Path(td) / "pkg-srcdir"
        clean_srcdir.mkdir()
        prep_cmd = (
            f'set -euo pipefail; warning() {{ echo "WARN: $*" >&2; }}; '
            f'startdir="{pkg_prod}"; srcdir="{clean_srcdir}"; '
            f'source "{pkg_prod / "PKGBUILD"}"; prepare'
        )
        clean_env = {k: v for k, v in os.environ.items() if k != "OMAFAZE_ALLOW_DIRTY_BUILD"}
        r_prep = subprocess.run(["bash", "-c", prep_cmd], capture_output=True, text=True, env=clean_env)
        bs_text = (clean_srcdir / "build-source.json").read_text() if (clean_srcdir / "build-source.json").is_file() else ""
        bs_json = json.loads(bs_text) if bs_text.strip() else {}
        check("clean-tree PKGBUILD prepare() archives cleanly without OMAFAZE_ALLOW_DIRTY_BUILD=1",
              r_prep.returncode == 0
              and bs_json.get("clean") is True
              and not (clean_srcdir / "source-tree").is_symlink()
              and (clean_srcdir / "source-tree" / "Cargo.toml").is_file(),
              r_prep.stdout + r_prep.stderr)

        # Dirty shipped file refuses PKGBUILD prepare() without OMAFAZE_ALLOW_DIRTY_BUILD=1.
        (repo / "src" / "lib.rs").write_text("pub fn dirty() {}\n")
        dirty_srcdir = Path(td) / "pkg-srcdir-dirty"
        dirty_srcdir.mkdir()
        prep_dirty_cmd = prep_cmd.replace(f'srcdir="{clean_srcdir}"', f'srcdir="{dirty_srcdir}"')
        r_prep_d = subprocess.run(["bash", "-c", prep_dirty_cmd], capture_output=True, text=True, env=clean_env)
        check("dirty-tree PKGBUILD prepare() fails closed without OMAFAZE_ALLOW_DIRTY_BUILD=1",
              r_prep_d.returncode != 0 and "uncommitted changes" in r_prep_d.stderr,
              r_prep_d.stdout + r_prep_d.stderr)


def test_aud10():
    print("== AUD-10: g3 archive fallback uses qualified_release.package ==")
    if not shutil.which("zstd") or not shutil.which("bsdtar"):
        print("SKIP AUD-10 (zstd or bsdtar unavailable)")
        return
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        repo = tmp / "repo"
        pkg_dir = repo / "packaging" / "arch" / "production"
        pkg_dir.mkdir(parents=True)
        out_dir = tmp / "out"
        out_dir.mkdir()
        old_bytes = b"old-0.1.0-1-disk-binary"
        qual_bytes = b"qualified-0.1.0-9-disk-binary"
        old_sha = make_fake_pkg_tar_zst(pkg_dir / "omafaze-disk-integration-0.1.0-1-x86_64.pkg.tar.zst", old_bytes)
        qual_name = "omafaze-disk-integration-0.1.0-9-x86_64.pkg.tar.zst"
        qual_disk_sha = sha256_bytes(qual_bytes)

        manifest_path = tmp / "manifest.json"
        qual_stage = tmp / "qual-stage"
        qual_stage.mkdir()
        qual_sha = make_fake_pkg_tar_zst(qual_stage / qual_name, qual_bytes)
        manifest_path.write_text(json.dumps({
            "package": {
                "file": "omafaze-disk-integration-0.1.0-1-x86_64.pkg.tar.zst",
                "sha256": old_sha,
            },
            "components": {"disk": sha256_bytes(old_bytes)},
            "qualified_release": {
                "package": {"file": qual_name, "sha256": qual_sha},
                "components": {"disk": qual_disk_sha},
            },
        }))

        for sname in G3_SCRIPTS:
            block = extract_fallback_block(ROOT / "scripts" / sname)
            disk_var = "DISK_BIN" if sname == "g3-assemble-production-bundle.sh" else "disk_bin"
            sha_var = "_disk_sha" if sname == "g3-assemble-production-bundle.sh" else "disk_sha"
            harness = f"""set -uo pipefail
script_dir="{ROOT / 'scripts'}"
repo_root="{repo}"
_PROV_MANIFEST="{manifest_path}"
EXPECTED_DISK_SHA256="{qual_disk_sha}"
OUT_DIR="{out_dir / sname}"
mkdir -p "$OUT_DIR"
qualification=()
{disk_var}="/nonexistent"
{sha_var}="0000000000000000000000000000000000000000000000000000000000000000"
say() {{ echo "SAY: $*"; }}
die() {{ echo "DIE: $*" >&2; exit 1; }}
{block}
echo "RESULT_SHA=${sha_var}"
"""
            # Case A: only stale 0.1.0-1 archive present -> must NOT extract or claim manifest-verified.
            r_stale = subprocess.run(["bash", "-c", harness], capture_output=True, text=True)
            check(f"{sname}: ignores stale 0.1.0-1 archive without false claim",
                  r_stale.returncode == 0
                  and "manifest-verified" not in r_stale.stdout
                  and f"RESULT_SHA={'0' * 64}" in r_stale.stdout,
                  r_stale.stdout + r_stale.stderr)

            # Case B: matching qualified archive present -> extracted & verified.
            env_b = dict(os.environ, OMAFAZE_ARCHIVE_DIR=str(qual_stage))
            r_ok = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, env=env_b)
            check(f"{sname}: extracts and verifies qualified_release.package archive",
                  r_ok.returncode == 0
                  and "manifest-verified" in r_ok.stdout
                  and f"RESULT_SHA={qual_disk_sha}" in r_ok.stdout,
                  r_ok.stdout + r_ok.stderr)

            # Case C: tampered qualified archive -> fails closed without false claim.
            bad_stage = tmp / f"bad-{sname}"
            bad_stage.mkdir()
            make_fake_pkg_tar_zst(bad_stage / qual_name, b"tampered-bytes")
            env_c = dict(os.environ, OMAFAZE_ARCHIVE_DIR=str(bad_stage))
            r_bad = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, env=env_c)
            check(f"{sname}: refuses tampered qualified archive without false claim",
                  r_bad.returncode != 0 and "manifest-verified" not in r_bad.stdout,
                  r_bad.stdout + r_bad.stderr)

            # Case D: hash-matching archive whose extracted binary != EXPECTED_DISK_SHA256.
            bad_expect_harness = harness.replace(
                f'EXPECTED_DISK_SHA256="{qual_disk_sha}"',
                f'EXPECTED_DISK_SHA256="{"f" * 64}"',
            )
            r_mm = subprocess.run(["bash", "-c", bad_expect_harness], capture_output=True, text=True, env=env_b)
            check(f"{sname}: refuses extracted member mismatch before manifest-verified log",
                  r_mm.returncode != 0 and "manifest-verified" not in r_mm.stdout,
                  r_mm.stdout + r_mm.stderr)


def test_followup_issues():
    print("== Follow-up #4/#6: lib-efivar-db.sh policy & resolve-release-pin.py controls ==")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        # Follow-up #4: lib-efivar-db.sh case-insensitive spec GUID + unknown ignored + symlink refused.
        efiv = tmp / "efivars"
        efiv.mkdir()
        (efiv / "db-D719B2CB-3D3A-4596-A3BC-DAD00E67656F").write_bytes(b"\x27\x00\x00\x00specdb")
        (efiv / "db-11111111-2222-3333-4444-555555555555").write_bytes(b"\x27\x00\x00\x00junkdb")
        r_lib = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; efivar_db_candidates'],
            capture_output=True, text=True,
            env=dict(os.environ, EFIVARS_DIR=str(efiv), DMI_DIR=str(tmp / "nodmi")),
        )
        check("lib-efivar-db.sh accepts uppercase spec db and ignores unknown GUID",
              r_lib.returncode == 0
              and "db-D719B2CB-3D3A-4596-A3BC-DAD00E67656F" in r_lib.stdout
              and "11111111" not in r_lib.stdout,
              r_lib.stdout + r_lib.stderr)
        sym_tgt = tmp / "sym-db"
        sym_tgt.write_bytes(b"\x27\x00\x00\x00sym")
        (efiv / "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f").symlink_to(sym_tgt)
        r_sym = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; efivar_db_candidates'],
            capture_output=True, text=True,
            env=dict(os.environ, EFIVARS_DIR=str(efiv), DMI_DIR=str(tmp / "nodmi")),
        )
        check("lib-efivar-db.sh refuses symlink spec db",
              r_sym.returncode != 0 and "not a regular file" in r_sym.stderr,
              r_sym.stdout + r_sym.stderr)

        # Final review A: resolve_firmware_db_var must NOT swallow efivar_db_candidates rc != 0.
        dest_db = tmp / "resolved-db.bin"
        r_res_sym = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; resolve_firmware_db_var "{dest_db}"'],
            capture_output=True, text=True,
            env=dict(os.environ, EFIVARS_DIR=str(efiv), DMI_DIR=str(tmp / "nodmi")),
        )
        check("lib-efivar-db.sh resolve_firmware_db_var fails closed when valid copy precedes symlink",
              r_res_sym.returncode != 0 and not dest_db.exists() and "not a regular file" in r_res_sym.stderr,
              r_res_sym.stdout + r_res_sym.stderr)

        # Disagreeing spec-GUID db vs DMI-trusted alias db must fail closed.
        (efiv / "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f").unlink()
        (efiv / "db-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x27\x00\x00\x00aliasdb")
        dmi = tmp / "dmi"
        dmi.mkdir()
        (dmi / "sys_vendor").write_text("LENOVO\n")
        (dmi / "product_name").write_text("83UR\n")
        (dmi / "bios_vendor").write_text("LENOVO\n")
        (dmi / "bios_version").write_text("TTCN19WW\n")
        dest_dis = tmp / "dis-db.bin"
        r_dis = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; resolve_firmware_db_var "{dest_dis}"'],
            capture_output=True, text=True,
            env=dict(os.environ, EFIVARS_DIR=str(efiv), DMI_DIR=str(dmi)),
        )
        check("lib-efivar-db.sh refuses disagreeing spec and DMI-trusted alias db",
              r_dis.returncode != 0 and not dest_dis.exists() and "disagrees" in r_dis.stderr,
              r_dis.stdout + r_dis.stderr)

        # Duplicate JSON keys in firmware-policy.json must fail closed.
        dup_pol = tmp / "dup-policy.json"
        dup_pol.write_text('{"schema_version":1,"schema_version":1,"sys_vendor":"LENOVO"}')
        r_dup_pol = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; efivar_db_insyde_trusted'],
            capture_output=True, text=True,
            env=dict(os.environ, DMI_DIR=str(dmi), FIRMWARE_POLICY_FILE=str(dup_pol)),
        )
        check("lib-efivar-db.sh refuses duplicate JSON keys in firmware-policy.json",
              r_dup_pol.returncode != 0,
              r_dup_pol.stdout + r_dup_pol.stderr)

        # Truncated db (<= 4 bytes) refused.
        efiv_trunc = tmp / "efivars-trunc"
        efiv_trunc.mkdir()
        (efiv_trunc / "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(b"\x27\x00\x00\x00")
        dest_tr = tmp / "tr-db.bin"
        r_tr = subprocess.run(
            ["bash", "-c", f'source "{ROOT / "scripts/lib-efivar-db.sh"}"; resolve_firmware_db_var "{dest_tr}"'],
            capture_output=True, text=True,
            env=dict(os.environ, EFIVARS_DIR=str(efiv_trunc), DMI_DIR=str(tmp / "nodmi")),
        )
        check("lib-efivar-db.sh refuses truncated 4-byte db",
              r_tr.returncode != 0 and "truncated" in r_tr.stderr,
              r_tr.stdout + r_tr.stderr)

        # Final review F: g2/g3 read_efivar_byte, g3 extract_spec_esl, g4 inline checks, m7 read_var_present.
        def extract_bash_fn(script_path, fn_name):
            lines = script_path.read_text().splitlines()
            start = next(i for i, l in enumerate(lines) if l.startswith(f"{fn_name}()"))
            out = []
            for line in lines[start:]:
                out.append(line)
                if line == "}":
                    break
            return "\n".join(out)

        for sname in ("g2-production-preflight.sh", "g2-provision-production.sh", "g3-enroll-production.sh"):
            fn = extract_bash_fn(ROOT / "scripts" / sname, "read_efivar_byte")
            ef_mix = tmp / f"ef-mix-{sname}"
            ef_mix.mkdir()
            (ef_mix / "SecureBoot-8BE4DF61-93CA-11D2-AA0D-00E098032B8C").write_bytes(b"\x06\x00\x00\x00\x01")
            (ef_mix / "SecureBoot-11111111-2222-3333-4444-555555555555").write_bytes(b"\x06\x00\x00\x00\x00")
            r_ok = subprocess.run(
                ["bash", "-c", f'{fn}\nEFIVARS_DIR="{ef_mix}"; read_efivar_byte SecureBoot'],
                capture_output=True, text=True,
            )
            check(f"{sname}: uppercase spec GUID accepted, unknown ignored",
                  r_ok.returncode == 0 and r_ok.stdout == "1", r_ok.stdout + r_ok.stderr)
            # Truncated copy alongside valid copy must fail closed (regardless of order).
            (ef_mix / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x06\x00\x00\x00")
            r_t = subprocess.run(
                ["bash", "-c", f'{fn}\nEFIVARS_DIR="{ef_mix}"; read_efivar_byte SecureBoot'],
                capture_output=True, text=True,
            )
            check(f"{sname}: truncated 4-byte copy alongside valid copy refused",
                  r_t.returncode != 0 and "invalid length" in r_t.stderr, r_t.stdout + r_t.stderr)
            (ef_mix / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x06\x00\x00\x00\x00")
            r_d = subprocess.run(
                ["bash", "-c", f'{fn}\nEFIVARS_DIR="{ef_mix}"; read_efivar_byte SecureBoot'],
                capture_output=True, text=True,
            )
            check(f"{sname}: disagreeing case-variant copies refused",
                  r_d.returncode != 0 and "disagree" in r_d.stderr, r_d.stdout + r_d.stderr)

        for sname in ("g3-verify-candidate.sh", "g3-prepare-production-candidate.sh"):
            fn = extract_bash_fn(ROOT / "scripts" / sname, "extract_spec_esl")
            ef_e = tmp / f"ef-esl-{sname}"
            ef_e.mkdir()
            out_e = tmp / f"out-esl-{sname}"
            out_e.mkdir()
            (ef_e / "PK-8BE4DF61-93CA-11D2-AA0D-00E098032B8C").write_bytes(b"\x27\x00\x00\x00pkdata")
            r_eok = subprocess.run(
                ["bash", "-c", f'die() {{ echo "DIE: $*" >&2; exit 1; }}\nEFIVARS_DIR="{ef_e}"; OUT_DIR="{out_e}"\n{fn}\nextract_spec_esl PK 8be4df61-93ca-11d2-aa0d-00e098032b8c "{out_e}/PK.esl" 0'],
                capture_output=True, text=True,
            )
            check(f"{sname}: extract_spec_esl accepts uppercase spec GUID",
                  r_eok.returncode == 0 and (out_e / "PK.esl").read_bytes() == b"pkdata",
                  r_eok.stdout + r_eok.stderr)
            (ef_e / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(b"\x27\x00\x00\x00")
            r_eempty = subprocess.run(
                ["bash", "-c", f'die() {{ echo "DIE: $*" >&2; exit 1; }}\nEFIVARS_DIR="{ef_e}"; OUT_DIR="{out_e}"\n{fn}\nextract_spec_esl dbx d719b2cb-3d3a-4596-a3bc-dad00e67656f "{out_e}/dbx.esl" 1 1'],
                capture_output=True, text=True,
            )
            check(f"{sname}: extract_spec_esl accepts valid 4-byte empty dbx",
                  r_eempty.returncode == 0
                  and (out_e / "dbx.esl").is_file()
                  and (out_e / "dbx.esl").read_bytes() == b"",
                  r_eempty.stdout + r_eempty.stderr)
            (ef_e / "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f").write_bytes(b"\x27\x00\x00")
            r_etr = subprocess.run(
                ["bash", "-c", f'die() {{ echo "DIE: $*" >&2; exit 1; }}\nEFIVARS_DIR="{ef_e}"; OUT_DIR="{out_e}"\n{fn}\nextract_spec_esl dbx d719b2cb-3d3a-4596-a3bc-dad00e67656f "{out_e}/dbx.esl" 1 1'],
                capture_output=True, text=True,
            )
            check(f"{sname}: extract_spec_esl rejects truncated 3-byte dbx",
                  r_etr.returncode != 0 and "truncated" in r_etr.stderr,
                  r_etr.stdout + r_etr.stderr)
            (ef_e / "PK-8BE4DF61-93CA-11D2-AA0D-00E098032B8C").write_bytes(b"\x27\x00\x00\x00")
            r_pk4 = subprocess.run(
                ["bash", "-c", f'die() {{ echo "DIE: $*" >&2; exit 1; }}\nEFIVARS_DIR="{ef_e}"; OUT_DIR="{out_e}"\n{fn}\nextract_spec_esl PK 8be4df61-93ca-11d2-aa0d-00e098032b8c "{out_e}/PK.esl" 0'],
                capture_output=True, text=True,
            )
            check(f"{sname}: extract_spec_esl rejects truncated 4-byte PK",
                  r_pk4.returncode != 0 and "truncated" in r_pk4.stderr,
                  r_pk4.stdout + r_pk4.stderr)

        # g4-assemble-* LoaderEntrySelected inline validation check.
        g4_text = (ROOT / "scripts" / "g4-assemble-insyde-recovery.sh").read_text()
        g4_start = g4_text.index("entry=$(python3 - ")
        g4_end = g4_text.index("exit 1; }", g4_start) + len("exit 1; }")
        g4_block = g4_text[g4_start:g4_end]
        ef_g4 = tmp / "ef-g4"
        ef_g4.mkdir()
        good_sel = b"\x06\x00\x00\x00" + "omafaze-recovery-test.efi".encode("utf-16-le") + b"\x00\x00"
        (ef_g4 / "LoaderEntrySelected-4A67B082-0A4C-41CF-B6C7-440B29BB8C4F").write_bytes(good_sel)
        r_g4ok = subprocess.run(
            ["bash", "-c", f'efivars="{ef_g4}"\n{g4_block}\nprintf "%s" "$entry"'],
            capture_output=True, text=True,
        )
        check("g4-assemble-insyde-recovery.sh accepts uppercase LoaderEntrySelected GUID",
              r_g4ok.returncode == 0 and r_g4ok.stdout == "omafaze-recovery-test.efi",
              r_g4ok.stdout + r_g4ok.stderr)
        (ef_g4 / "LoaderEntrySelected-4A67B082-0A4C-41CF-B6C7-440B29BB8C4F").write_bytes(good_sel + b"x\x00")
        r_g4tr = subprocess.run(
            ["bash", "-c", f'efivars="{ef_g4}"\n{g4_block}'],
            capture_output=True, text=True,
        )
        check("g4-assemble-insyde-recovery.sh rejects trailing data after NUL",
              r_g4tr.returncode != 0 and "trailing" in r_g4tr.stderr,
              r_g4tr.stdout + r_g4tr.stderr)

        # m7-verify-firmware-target.py read_var_present uppercase dbx & truncated non-dbx.
        import importlib.util as _ilu
        from importlib.machinery import SourceFileLoader as _SFL
        _mloader = _SFL("m7v", str(ROOT / "scripts" / "m7-verify-firmware-target.py"))
        _mspec = _ilu.spec_from_loader("m7v", _mloader)
        _m7 = _ilu.module_from_spec(_mspec)
        _mspec.loader.exec_module(_m7)
        ef_m7 = tmp / "ef-m7"
        ef_m7.mkdir()
        (ef_m7 / "dbx-D719B2CB-3D3A-4596-A3BC-DAD00E67656F").write_bytes(b"\x27\x00\x00\x00")
        pres, val = _m7.read_var_present(ef_m7, "dbx", [_m7.DB_GUID])
        check("m7 read_var_present detects uppercase present-but-empty dbx",
              pres is True and val is not None and val[1] == b"", repr((pres, val)))
        (ef_m7 / "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x27\x00\x00\x00")
        try:
            _m7.read_var(ef_m7, "PK", _m7.GLOBAL_GUIDS)
            _pk_trunc_ok = False
        except _m7.Fail:
            _pk_trunc_ok = True
        check("m7 read_var rejects truncated 4-byte PK", _pk_trunc_ok)

        # Follow-up #6: resolve-release-pin.py explicit qualification-record & env gating.
        manifest = tmp / "release-provenance.json"
        qual_pkg = tmp / "omafaze-disk-integration-0.1.0-9-x86_64.pkg.tar.zst"
        qual_pkg.write_bytes(b"dummy")
        manifest.write_text(json.dumps({
            "qualified_release": {
                "components": {"disk": "a" * 64},
                "package": {"file": "omafaze-disk-integration-0.1.0-8-x86_64.pkg.tar.zst", "sha256": "b" * 64},
                "regular_file_sha256": {"usr/bin/omafaze-disk": "a" * 64},
            }
        }))
        rec = tmp / "evil-rec.json"
        rec_bytes = b'{"schema_version":1,"status":"qualification-only"}\n'
        rec.write_bytes(rec_bytes)
        rec_sha = sha256_bytes(rec_bytes)
        clean_env = {k: v for k, v in os.environ.items() if k != "OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES"}
        clean_env["OMAFAZE_QUALIFICATION_RECORD"] = str(rec)
        # Ungated env var must be ignored (fails with file missing, not reading rec).
        r_env = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(manifest),
             "--qualification-admission", rec_sha, "--predecessor", "c" * 64,
             "--archive-dir", str(tmp)],
            capture_output=True, text=True, env=clean_env,
        )
        check("resolve-release-pin.py ignores OMAFAZE_QUALIFICATION_RECORD without opt-in",
              r_env.returncode != 0 and "does not match" not in r_env.stderr,
              r_env.stdout + r_env.stderr)
        # Relative --qualification-record rejected.
        r_rel = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(manifest),
             "--qualification-admission", rec_sha, "--qualification-record", "rel/rec.json",
             "--predecessor", "c" * 64, "--archive-dir", str(tmp)],
            capture_output=True, text=True, env=clean_env,
        )
        check("resolve-release-pin.py rejects relative --qualification-record",
              r_rel.returncode != 0 and "absolute path" in r_rel.stderr,
              r_rel.stdout + r_rel.stderr)
        # Symlink --qualification-record rejected.
        rec_sym = tmp / "sym-rec.json"
        rec_sym.symlink_to(rec)
        r_rsym = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(manifest),
             "--qualification-admission", rec_sha, "--qualification-record", str(rec_sym),
             "--predecessor", "c" * 64, "--archive-dir", str(tmp)],
            capture_output=True, text=True, env=clean_env,
        )
        check("resolve-release-pin.py rejects symlink --qualification-record",
              r_rsym.returncode != 0,
              r_rsym.stdout + r_rsym.stderr)
        # Malformed --qualification-admission rejected.
        r_adm = subprocess.run(
            [sys.executable, str(RESOLVE_PIN), "--manifest", str(manifest),
             "--qualification-admission", "not-a-sha256",
             "--qualification-record", str(rec),
             "--predecessor", "c" * 64, "--archive-dir", str(tmp)],
            capture_output=True, text=True, env=clean_env,
        )
        check("resolve-release-pin.py rejects malformed --qualification-admission",
              r_adm.returncode != 0 and "64-character" in r_adm.stderr,
              r_adm.stdout + r_adm.stderr)

        # Blocker 3: g4-assemble-production-successor.sh refuses symlinked /run/omafaze-omarchy-sync.lock
        # and tightens owned 0644 lock to 0600 (under isolated uid-0 bwrap).
        if shutil.which("bwrap"):
            bwrap_base = [
                "bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
                "--die-with-parent", "--clearenv",
                "--ro-bind", "/usr", "/usr", "--ro-bind", str(ROOT), "/repo",
                "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                "--symlink", "usr/lib", "/lib64", "--proc", "/proc", "--dev", "/dev",
                "--tmpfs", "/run", "--tmpfs", "/tmp",
                "--setenv", "PATH", "/usr/bin:/bin",
                "--setenv", "OMAFAZE_G4_ASSEMBLE_SUCCESSOR", "YES-ASSEMBLE-PRODUCTION-SUCCESSOR",
            ]
            r_g4sym = subprocess.run(
                bwrap_base + [
                    "/usr/bin/bash", "-c",
                    "ln -s /tmp/target /run/omafaze-omarchy-sync.lock && exec /usr/bin/bash /repo/scripts/g4-assemble-production-successor.sh",
                ],
                capture_output=True, text=True,
            )
            check("g4-assemble-production-successor.sh refuses symlinked sync lock",
                  r_g4sym.returncode != 0 and "unsafe lock file" in r_g4sym.stderr,
                  r_g4sym.stdout + r_g4sym.stderr)
            r_g4mode = subprocess.run(
                bwrap_base + [
                    "/usr/bin/bash", "-c",
                    "touch /run/omafaze-omarchy-sync.lock && chmod 0644 /run/omafaze-omarchy-sync.lock && "
                    "/usr/bin/bash /repo/scripts/g4-assemble-production-successor.sh >/dev/null 2>&1 || true; "
                    "stat -c %a /run/omafaze-omarchy-sync.lock",
                ],
                capture_output=True, text=True,
            )
            check("g4-assemble-production-successor.sh tightens 0644 lock to 0600",
                  r_g4mode.returncode == 0 and r_g4mode.stdout.strip() == "600",
                  r_g4mode.stdout + r_g4mode.stderr)
            # Real non-root flock contention check: uid 65534 cannot open/flock 0600 root lock.
            r_nonroot = subprocess.run(
                [
                    "bwrap", "--unshare-all", "--uid", "0", "--gid", "0",
                    "--die-with-parent", "--clearenv",
                    "--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/run",
                    "--setenv", "PATH", "/usr/bin:/bin",
                    "/usr/bin/bash", "-c",
                    "touch /run/omafaze-omarchy-sync.lock && chmod 0600 /run/omafaze-omarchy-sync.lock && "
                    "setpriv --reuid=65534 --regid=65534 --clear-groups flock -n /run/omafaze-omarchy-sync.lock true",
                ],
                capture_output=True, text=True,
            )
            check("non-root user cannot open/flock 0600 lock file",
                  r_nonroot.returncode != 0,
                  r_nonroot.stdout + r_nonroot.stderr)


if __name__ == "__main__":
    test_aud03()
    test_aud10()
    test_followup_issues()
    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
