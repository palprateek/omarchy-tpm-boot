#!/usr/bin/env python3
"""Read-only independent review of the M7 fresh recovery candidate.

Derived from the qualified M6 drill checker (scripts/m6-review-check.py)
with M7 pins: fresh candidate f258bcea…, populated-dbx baseline, and
recovery-evidence directory defaults. Verifies /root/m7-recovery-review
bindings against live state and the preserved post-update recovery
evidence. Prints REVIEW_BINDINGS_VERIFIED only if every check passes.
Set M7_EXPECTED_REVIEW_SHA to the digest printed by assembler prepare
for the current boot before running. Never signs, stages, or writes.
"""
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

REVIEW = Path(os.environ.get("M7_REVIEW_DIR", "/root/m7-recovery-review"))
EVID = Path(os.environ.get("M7_EVIDENCE_DIR", "/root/m7-recovery-evidence-Dtez7dnK"))
STATE = Path("/var/lib/omafaze-disk")
EXPECTED_REVIEW_SHA = os.environ.get("M7_EXPECTED_REVIEW_SHA", "")
EXPECTED_CANDIDATE = "f258bcea399efa9bb77d972d0ce4b3276c36f03c3ff18e792906942b28d85be3"
EXPECTED_AUTHENTICODE = "5fba523d577a3557423943e32d552948330f16cba9ae3caa64b0fb45d42720c9"
EXPECTED_RECOVERY = "012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d"
FAILURES = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}: {label} {detail}".rstrip())
    if not ok:
        FAILURES.append(label)


def sha256(b):
    return hashlib.sha256(b).digest()


def tup(obj):
    return obj["values"] if isinstance(obj, dict) else obj


def genesis_runtime(base):
    # sha256() already returns digest bytes; do not call .digest() again.
    sysinit = sha256(base[2] + sha256(b"sysinit"))
    return [base[0], base[1], sha256(sysinit + sha256(b"ready")), base[3]]


# 1. Review digest.
review_bytes = (REVIEW / "recovery-auth-review.json").read_bytes()
auth = json.loads(review_bytes)
check("review digest", bool(EXPECTED_REVIEW_SHA) and sha256(review_bytes).hex() == EXPECTED_REVIEW_SHA,
      "(set M7_EXPECTED_REVIEW_SHA to the prepare output digest)" if not EXPECTED_REVIEW_SHA else "")

# 2. Candidate and recovery UKI identities.
cand = (REVIEW / "candidate.efi").read_bytes()
rec = (REVIEW / "target-dbx-recovery.efi").read_bytes()
check("candidate manifest", hashlib.sha256(cand).hexdigest() == EXPECTED_CANDIDATE)
check("candidate auth binding", bytes(auth["candidate_manifest"]).hex() == EXPECTED_CANDIDATE)
check("recovery UKI identity", hashlib.sha256(rec).hexdigest() == EXPECTED_RECOVERY)
check("recovery auth binding", bytes(auth["recovery_uki_sha256"]).hex() == EXPECTED_RECOVERY)
esp_rec = Path(f"/boot/EFI/Linux/omafaze-recovery-{EXPECTED_RECOVERY}.efi")
check("recovery ESP copy identical", esp_rec.is_file() and esp_rec.read_bytes() == rec)

# 3. Recovery boot identity (fresh boot, current boot).
boot_id = bytes.fromhex(Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", ""))
check("review boot-id.bin == current boot", (REVIEW / "boot-id.bin").read_bytes() == boot_id)
check("auth publication_boot == current boot", bytes(auth["publication_boot"]) == boot_id)
ev_manifest = (EVID / "manifest.txt").read_text(errors="replace") if (EVID / "manifest.txt").exists() else ""
check("evidence boot_id == current boot", boot_id.hex() in ev_manifest.replace("-", ""))

# 4. Tuple bindings + genesis_runtime form.
prospective = json.loads((REVIEW / "prospective-tuple.json").read_text())
recovery_tuple_doc = json.loads((REVIEW / "recovery-tuple.json").read_text())
cand_tuple = [bytes(v) for v in tup(prospective["tuple"])]
rec_base = [bytes(v) for v in tup(recovery_tuple_doc["tuple"])]
auth_cand = [bytes(v) for v in tup(auth["candidate_tuple"])]
auth_rec_base = [bytes(v) for v in tup(auth["recovery_base_tuple"])]
auth_rec_runtime = [bytes(v) for v in tup(auth["recovery_runtime_tuple"])]
check("prospective artifacts == candidate manifest", prospective.get("artifacts_sha256") == EXPECTED_CANDIDATE)
check("candidate tuple == auth", cand_tuple == auth_cand)
check("recovery tuple == auth base", rec_base == auth_rec_base)
check("recovery runtime == genesis_runtime(base)", genesis_runtime(auth_rec_base) == auth_rec_runtime)

# 5. Prospective reconstruction with installed predictor (read-only computation).
def derive(uki_name):
    args = ["/usr/bin/omafaze-disk", "prospective-tuple", "--profile", "insyde-systemd-stub-v1",
            "--uki", str(REVIEW / uki_name), "--loader", str(REVIEW / "target-loader.efi"),
            "--event-log", str(REVIEW / "target-event-log.bin"),
            "--current-uki", str(REVIEW / "target-current.efi"),
            "--pk-esl", str(REVIEW / "PK.esl"), "--kek-esl", str(REVIEW / "KEK.esl"),
            "--db-esl", str(REVIEW / "db.esl"), "--authority-esl", str(REVIEW / "db.esl")]
    if (REVIEW / "dbx.esl").stat().st_size:
        args += ["--dbx-esl", str(REVIEW / "dbx.esl")]
    if Path("/boot/loader/credentials").is_dir():
        args += ["--credentials-dir", "/boot/loader/credentials"]
    proc = subprocess.run(args, capture_output=True, text=True)
    if proc.returncode != 0:
        return None, proc.stderr.strip()[:300], ""
    parsed = json.loads(proc.stdout)
    return [bytes(v) for v in tup(parsed["tuple"])], "", parsed.get("authenticode_sha256", "")


cand2, err1, cand_auth = derive("candidate.efi")
check("derived candidate tuple == auth", cand2 == auth_cand, err1)
check("candidate authenticode pin", cand_auth == EXPECTED_AUTHENTICODE, cand_auth)
rec2, err2, _rec_auth = derive("target-dbx-recovery.efi")
check("derived recovery tuple == auth base", rec2 == auth_rec_base, err2)

# 6. Exact observed Secure Boot baseline: signed hashes == staged == live efivars.
def efivar_body(name, guid):
    import stat as _stat
    efivars_dir = Path("/sys/firmware/efi/efivars")
    prefix = f"{name}-"
    target = guid.lower()
    bodies = []
    try:
        entries = list(efivars_dir.iterdir())
    except OSError:
        return None
    for p in entries:
        if not p.name.startswith(prefix) or p.name[len(prefix):].lower() != target:
            continue
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                if not _stat.S_ISREG(os.fstat(fd).st_mode):
                    return "DISAGREE"
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    raw = fh.read()
            finally:
                if fd >= 0:
                    os.close(fd)
        except OSError:
            return "DISAGREE"
        if len(raw) < 4:
            return "DISAGREE"
        bodies.append(raw[4:])
    if not bodies:
        return None
    return bodies[0] if all(b == bodies[0] for b in bodies) else "DISAGREE"


def global_body(name):
    return efivar_body(name, "8be4df61-93ca-11d2-aa0d-00e098032b8c")


baseline = auth["baseline"]
for label, key, fname, live in [
    ("loader", "loader_sha256", "target-loader.efi", None),
    ("PK", "pk_esl_sha256", "PK.esl", global_body("PK")),
    ("KEK", "kek_esl_sha256", "KEK.esl", global_body("KEK")),
    ("db", "db_esl_sha256", "db.esl", efivar_body("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f")),
    ("dbx", "dbx_esl_sha256", "dbx.esl", efivar_body("dbx", "d719b2cb-3d3a-4596-a3bc-dad00e67656f") or b""),
    ("authority", "authority_esl_sha256", "db.esl", efivar_body("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f")),
]:
    staged = (REVIEW / fname).read_bytes()
    ok = bytes(baseline[key]) == sha256(staged) and (live is None or live == staged)
    check(f"baseline {label} signed==staged==live", ok)
sec_boot = efivar_body("SecureBoot", "8be4df61-93ca-11d2-aa0d-00e098032b8c")
setup_mode = efivar_body("SetupMode", "8be4df61-93ca-11d2-aa0d-00e098032b8c")
check("SecureBoot enabled / SetupMode disabled", sec_boot == b"\x01" and setup_mode == b"\x00")

# 7. Canonical approval authority binding.
pub_review = (REVIEW / "approval-signer.pub").read_bytes()
pub_canonical = (STATE / "enrollment/signer.pub").read_bytes()
pub_issuer_approval = (STATE / "issuer-approval/approval-signer.pub").read_bytes()
check("approval pub review == canonical == issuer-approval",
      pub_review == pub_canonical == pub_issuer_approval)
signer_name = sha256(pub_canonical[2:])
check("approval signer name binding", list(signer_name) == auth["approval_signer"])

# 8. Live anchor/witness/generation/ledger binding.
enrollment = json.loads((STATE / "issuer/issuer-enrollment.json").read_text())
ledger = json.loads((STATE / "issuer/issuer-attempt.json").read_text())
check("ledger idle gen8/18", ledger.get("state") == "idle" and ledger.get("generation") == 8 and ledger.get("nv_debits") == 18)
check("auth predecessor generation", auth["predecessor_generation"] == ledger["generation"])
check("auth predecessor anchor", bytes(auth["predecessor_anchor"]) == bytes(ledger["anchor"]["value"]))
check("auth predecessor witness", bytes(auth["predecessor_witness"]) == bytes(ledger["witness"]["value"]))
check("auth witness index/policy",
      auth["witness_index"] == enrollment["witness"]["index"]
      and bytes(auth["witness_auth_policy"]) == bytes(enrollment["witness"]["authorization_policy"]))
for kind in ("anchor", "witness"):
    idx = f"0x{int(enrollment[kind]['index']):08x}"
    proc = subprocess.run(["tpm2_nvread", "-C", idx, idx], capture_output=True)
    check(f"live {kind} == ledger", proc.returncode == 0 and proc.stdout == bytes(ledger[kind]["value"]))
anchor_name_live = (REVIEW / "anchor-name").read_text().strip()
check("anchor-name file == auth anchor_name", bytes.fromhex(anchor_name_live)[2:].hex() == bytes(auth["anchor_name"]).hex())

# 9. Sealed enrollment + root/device binding.
sealed = json.loads((STATE / "enrollment/enrollment.json").read_text())
check("sealed root_uuid == auth root", bytes(sealed["root_uuid"]) == bytes(auth["root"]["uuid"]))
bundle = json.loads((Path("/boot/approval") / f"{bytes(ledger['anchor']['value']).hex()}.bundle").read_text())
approval = json.loads(base64.b64decode(bundle["approval_json_b64"], validate=True))
check("ESP approval root == auth root", approval["root"] == auth["root"])
check("ESP approval header_bytes", approval["header_bytes"] == enrollment["authorities"]["header_bytes"])
with open(sealed["device"], "rb") as fh:
    header = fh.read(approval["header_bytes"])
check("LUKS header sha == auth root", sha256(header) == bytes(auth["root"]["header_sha256"]))
proc = subprocess.run(
    ["/usr/bin/omafaze-disk", "verify-enrollment", "--directory", str(STATE / "enrollment"),
     "--predecessor-uki", "/boot/EFI/Linux/omafaze-f3b5de9635a2ca5a6d3216a0310c21e850dba3cfb3518bb434126660b90cfea7.efi"],
    capture_output=True, text=True)
check("canonical enrollment verifies (predecessor UKI)", proc.returncode == 0 and "CANONICAL_ENROLLMENT_VERIFIED" in proc.stdout,
      proc.stderr.strip()[:200])

# 10. Eligibility in current recovery boot.
pcr_dir = Path("/sys/class/tpm/tpm0/pcr-sha256")
live_pcr11 = bytes.fromhex((pcr_dir / "11").read_text().strip())
check("live PCR11 == signed recovery runtime", live_pcr11 == auth_rec_runtime[2])
cmdline = Path("/proc/cmdline").read_text()
check("recovery cmdline context", "omafaze.recovery=1" in cmdline.split() and not any(t.startswith("omafaze.unlock=") for t in cmdline.split()))
selected = Path("/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").read_bytes()[4:].decode("utf-16-le").rstrip("\x00")
check("booted entry is hardened recovery UKI", selected == f"omafaze-recovery-{EXPECTED_RECOVERY}.efi")
check("no production handoff", not Path("/run/omafaze-disk/boot/handoff.json").exists())

if FAILURES:
    print(f"REVIEW_BINDINGS_FAILED ({len(FAILURES)}): {', '.join(FAILURES)}")
    sys.exit(1)
print("REVIEW_BINDINGS_VERIFIED")
