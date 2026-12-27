#!/usr/bin/env bash
# Assemble a physical Insyde M4 forward-recovery recalibration bundle
# from an authenticated omafaze.recovery=1 physical recovery boot. No ESP, loader,
# TPM or LUKS writes; Rust validates the signed bundle before staging.
set -euo pipefail
umask 077

usage() {
    echo "Usage in physical Insyde recovery boot as root:" >&2
    echo "  $0 prepare <transition_unexpected_baseline|transition_firmware_rejected|cancel_post_nv_drift|idle_unexpected_baseline> <new work directory>" >&2
    echo "  $0 authorize <work directory> <approval PEM> <approved recovery SHA-256>" >&2
    exit 2
}

ALLOW_ENV_OVERRIDES="${OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES:-0}"
if [[ $ALLOW_ENV_OVERRIDES != "1" ]]; then
    export PATH="/usr/bin:/bin" PYTHONDONTWRITEBYTECODE=1
    unset OMAFAZE_DISK_BIN OMAFAZE_COORDINATOR_BIN EFIVARS_DIR DMI_DIR \
          FIRMWARE_POLICY_FILE LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH
fi
LOCK_FILE="/run/omafaze-omarchy-sync.lock"
if [[ ${1:-} == "--_g4r_locked" ]]; then
    shift
    /usr/bin/python3 - "$LOCK_FILE" <<'PYVERIFY' || { echo "Refusing: sync lock verification failed" >&2; exit 1; }
import fcntl, os, stat, sys
path = sys.argv[1]
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    st = os.fstat(fd)
    lst = os.lstat(path)
    mode = st.st_mode & 0o777
    if (
        not stat.S_ISREG(st.st_mode)
        or not os.path.samestat(st, lst)
        or st.st_nlink != 1
        or st.st_uid != 0
        or (mode & 0o077) != 0
    ):
        sys.exit(f"Refusing unsafe lock file: {path}")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        sys.exit(f"Refusing unlocked dispatch: {path} is not held")
    except BlockingIOError:
        pass
finally:
    os.close(fd)
PYVERIFY
else
    [[ $# -ge 1 && $EUID == 0 ]] || usage
    exec /usr/bin/python3 - "$LOCK_FILE" /usr/bin/bash "${BASH_SOURCE[0]}" "$@" <<'PYLOCK'
import fcntl, os, stat, subprocess, sys
path, bash_bin, script_path = sys.argv[1], sys.argv[2], sys.argv[3]
args = sys.argv[4:]
try:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
except OSError as exc:
    sys.exit(f"Refusing unsafe lock file {path}: {exc}")
try:
    st = os.fstat(fd)
    lst = os.lstat(path)
    mode = st.st_mode & 0o777
    if (
        not stat.S_ISREG(st.st_mode)
        or not os.path.samestat(st, lst)
        or st.st_nlink != 1
        or st.st_uid != 0
        or (mode & 0o022) != 0
    ):
        sys.exit(f"Refusing unsafe lock file {path}: uid={st.st_uid} nlink={st.st_nlink} mode={oct(mode)}")
    if (mode & 0o055) != 0:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            sys.exit(f"Refusing unsafe lock file {path}: cannot tighten mode {oct(mode)}: {exc}")
    fcntl.flock(fd, fcntl.LOCK_EX)
    proc = subprocess.run([bash_bin, script_path, "--_g4r_locked", *args])
    rc = proc.returncode
    sys.exit(128 - rc if rc < 0 else rc)
finally:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
PYLOCK
fi

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib-efivar-db.sh
source "$scripts/lib-efivar-db.sh"
[[ $# -ge 1 && $EUID == 0 ]] && efivar_db_insyde_trusted || usage
pacman -Q omafaze-disk-integration >/dev/null
if [[ $ALLOW_ENV_OVERRIDES == "1" ]]; then
    DISK_BIN="${OMAFAZE_DISK_BIN:-/usr/bin/omafaze-disk}"
    COORD_BIN="${OMAFAZE_COORDINATOR_BIN:-/usr/bin/omafaze-coordinator}"
else
    DISK_BIN="/usr/bin/omafaze-disk"
    COORD_BIN="/usr/bin/omafaze-coordinator"
fi
"$COORD_BIN" --help 2>/dev/null | grep -q 'validate-bundle' || {
    echo "Expected production coordinator binary" >&2
    exit 1
}
EXPECTED_RECOVERY_ENTRY="${M3C_EXPECTED_RECOVERY_ENTRY:-omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi}"
[[ $EXPECTED_RECOVERY_ENTRY =~ ^omafaze-recovery-[0-9a-f]{64}\.efi$ ]] || {
    echo "Refusing invalid M3C_EXPECTED_RECOVERY_ENTRY: $EXPECTED_RECOVERY_ENTRY" >&2
    exit 1
}
case "$1" in
    authorize)
        [[ $# == 4 && $4 =~ ^[0-9a-f]{64}$ ]] || usage
        [[ -d $2 && ! -L $2 ]] || { echo "Work directory missing or symlinked: $2" >&2; exit 1; }
        /usr/bin/python3 - "$2" <<'PYWDIR' || exit 1
import os, stat, sys
st = os.lstat(sys.argv[1])
if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:
    sys.exit(f"Refusing unsafe work directory: {sys.argv[1]}")
PYWDIR
        signer=$(realpath -- "$3")
        cd -- "$2"
        python3 "$scripts/g2-approval-signer.py" verify --pem "$signer" --pub approval-signer.pub
        python3 "$scripts/native-production-bundle.py" recovery \
            --work-dir . --bundle-dir bundle \
            --anchor-name "$(cat anchor-name)" --anchor-index "$(cat anchor-index)" \
            --nv-auth-policy "$(cat anchor-auth-policy)" --signer-pem "$signer" \
            --approved-recovery-sha256 "$4"
        python3 "$scripts/native-production-bundle.py" assemble --bundle-dir bundle \
            --anchor-name "$(cat anchor-name)"
        "$COORD_BIN" validate-bundle --bundle-dir bundle --live-check
        exit
        ;;
    prepare)
        [[ $# == 3 ]] || usage
        rec_mode=$2
        case "$rec_mode" in
            transition_unexpected_baseline|transition_firmware_rejected|cancel_post_nv_drift|idle_unexpected_baseline) ;;
            *) usage ;;
        esac
        ;;
    *) usage ;;
esac
work_dir="$3"
scratch=""
cleanup_work=1
cleanup_on_exit() {
    if [[ -n $scratch ]]; then
        rm -rf -- "$scratch"
    fi
    if [[ $cleanup_work -eq 1 ]]; then
        rm -rf -- "$work_dir"
    fi
}
mkdir -- "$work_dir"
trap cleanup_on_exit EXIT
cd -- "$work_dir"

state=/var/lib/omafaze-disk
issuer=$state/issuer
pending=$state/pending-candidate
loader=/boot/EFI/systemd/systemd-bootx64.efi
event_log=/sys/kernel/security/tpm0/binary_bios_measurements
efivars=/sys/firmware/efi/efivars

grep -qw 'omafaze\.recovery=1' /proc/cmdline && ! grep -q 'omafaze\.unlock=' /proc/cmdline || {
    echo "Expected an active omafaze.recovery=1 boot without omafaze.unlock" >&2
    exit 1
}
[[ ! -e /run/omafaze-disk/boot/handoff.json ]] || {
    echo "Unexpected live handoff present during recovery boot" >&2
    exit 1
}

entry=$(python3 - "$efivars" <<'PYEFI'
import os, stat, sys
efivars_dir = sys.argv[1]
target_guid = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
prefix = "LoaderEntrySelected-"
values = []
for e in os.scandir(efivars_dir):
    if not e.name.startswith(prefix):
        continue
    if e.name[len(prefix):].lower() != target_guid:
        continue
    fd = os.open(e.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 512:
            sys.exit(f"LoaderEntrySelected is not a bounded regular file: {e.path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(513)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) <= 6 or len(raw) > 512 or (len(raw) - 4) % 2 != 0:
        sys.exit(f"LoaderEntrySelected has invalid length: {e.path}")
    decoded = raw[4:].decode("utf-16-le", errors="strict")
    if "\x00" in decoded:
        decoded, _, tail = decoded.partition("\x00")
        if tail.strip("\x00"):
            sys.exit("LoaderEntrySelected contains trailing data after NUL terminator")
    if not decoded or decoded != decoded.strip():
        sys.exit("LoaderEntrySelected is empty or has surrounding whitespace")
    values.append(decoded)
if not values:
    sys.exit("LoaderEntrySelected missing under systemd loader GUID")
if any(v != values[0] for v in values[1:]):
    sys.exit("Ambiguous LoaderEntrySelected: case-variant copies disagree")
print(values[0], end="")
PYEFI
) || { echo "Failed to read validated LoaderEntrySelected" >&2; exit 1; }
[[ $entry == "$EXPECTED_RECOVERY_ENTRY" ]] || {
    echo "Expected exact hardened recovery UKI $EXPECTED_RECOVERY_ENTRY (got '$entry')" >&2
    exit 1
}
[[ $entry =~ ^omafaze-recovery-[0-9a-f]{64}\.efi$ ]] || {
    echo "Expected a digest-named Omafaze Recovery UKI boot (got '$entry')" >&2
    exit 1
}
recovery_uki=/boot/EFI/Linux/$entry
[[ $(sha256sum "$recovery_uki" | cut -d' ' -f1) == "${entry:17:64}" ]]
[[ -s $pending/target-dbx-recovery.efi ]] && cmp -s "$recovery_uki" "$pending/target-dbx-recovery.efi"
if [[ -f /var/lib/sbctl/keys/db/db.pem ]]; then
    sbverify --cert /var/lib/sbctl/keys/db/db.pem "$pending/candidate.efi"
    sbverify --cert /var/lib/sbctl/keys/db/db.pem "$recovery_uki"
elif [[ $ALLOW_ENV_OVERRIDES != "1" ]]; then
    echo "Missing Secure Boot verification certificate /var/lib/sbctl/keys/db/db.pem" >&2
    exit 1
fi

cp "$pending/candidate.efi" "$pending/prospective-tuple.json" \
   "$pending/recovery-tuple.json" "$pending/target-dbx-recovery.efi" \
   "$pending/PK.esl" "$pending/KEK.esl" "$pending/db.esl" "$pending/dbx.esl" .
cp "$recovery_uki" target-current.efi
cp "$loader" target-loader.efi
cp "$event_log" target-event-log.bin
cp "$issuer/writer-public.bin" writer-signer.pub
# Physical provisioning stores the approval public key in the sibling
# issuer-approval directory (not in the issuer dir as in guest fixtures).
cp "$state/issuer-approval/approval-signer.pub" .
cmp approval-signer.pub "$state/enrollment/signer.pub" || {
    echo "approval-signer.pub differs from canonical enrollment signer.pub" >&2
    exit 1
}
if [[ -f $pending/target-credentials.bin ]]; then
    cp "$pending/target-credentials.bin" .
fi
printf '{"schema_version":1,"profile":"insyde-systemd-stub-v1"}\n' >target-baseline.json

# Verify live Secure Boot databases still match the prepared snapshots.
python3 - "$efivars" <<'PYEFI' || exit 1
import os, stat, sys
from pathlib import Path

efivars_dir = sys.argv[1]
specs = [
    ("PK", "8be4df61-93ca-11d2-aa0d-00e098032b8c", "PK.esl", False, False),
    ("KEK", "8be4df61-93ca-11d2-aa0d-00e098032b8c", "KEK.esl", False, False),
    ("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", "db.esl", False, False),
    ("dbx", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", "dbx.esl", True, True),
]
MAX_EFIVAR_BYTES = 4 * 1024 * 1024
entries = list(os.scandir(efivars_dir))
for name, target_guid, snap, allow_absent, allow_empty in specs:
    prefix = f"{name}-"
    bodies = []
    for e in entries:
        if not e.name.startswith(prefix):
            continue
        if e.name[len(prefix):].lower() != target_guid:
            continue
        fd = os.open(e.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_EFIVAR_BYTES:
                sys.exit(f"EFI variable {name} is not a bounded regular file: {e.path}")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(MAX_EFIVAR_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw) > MAX_EFIVAR_BYTES:
            sys.exit(f"EFI variable {name} exceeds size bound: {e.path}")
        if (len(raw) < 4) if allow_empty else (len(raw) <= 4):
            sys.exit(f"EFI variable {name} is truncated: {e.path}")
        bodies.append(raw[4:])
    if not bodies:
        if allow_absent:
            if Path(snap).stat().st_size != 0:
                sys.exit(f"Live {name} absent but prepared {snap} is non-empty")
            continue
        sys.exit(f"Missing live EFI variable {name} under spec GUID {target_guid}")
    if any(b != bodies[0] for b in bodies[1:]):
        sys.exit(f"Ambiguous live EFI variable {name}: case-variant copies disagree")
    expected = Path(snap).read_bytes()
    if bodies[0] != expected:
        sys.exit(f"Live EFI variable {name} differs from prepared snapshot {snap}")
PYEFI

scratch=$(mktemp -d)
objcopy --dump-section ".initrd=$scratch/initrd" candidate.efi "$scratch/pe-copy"
mkdir "$scratch/root"
(cd "$scratch/root" && lsinitcpio -x "$scratch/initrd") >/dev/null
cmp "$scratch/root/usr/bin/omafaze-disk" "$DISK_BIN"
for name in enrollment.json signer.pub sealed.pub sealed.priv; do
    cmp "$scratch/root/etc/omafaze-disk/enrollment/$name" "$state/enrollment/$name"
done
measurement=/usr/share/omafaze-g4/measurement-input
if [[ -f $measurement ]]; then
    cmp "$scratch/root$measurement" "$measurement"
fi

esls=(--pk-esl PK.esl --kek-esl KEK.esl --db-esl db.esl --authority-esl db.esl)
dbx_args=()
cred_args=()
if [[ -s dbx.esl ]]; then
    dbx_args=(--dbx-esl dbx.esl)
fi
if [[ -d /boot/loader/credentials ]]; then
    cred_args=(--credentials-dir /boot/loader/credentials)
fi

"$DISK_BIN" prospective-tuple --profile insyde-systemd-stub-v1 \
    --uki candidate.efi --loader target-loader.efi --event-log target-event-log.bin \
    --current-uki target-current.efi "${esls[@]}" "${dbx_args[@]}" \
    "${cred_args[@]}" >verified-candidate-tuple.json
cmp prospective-tuple.json verified-candidate-tuple.json

"$DISK_BIN" prospective-tuple --profile insyde-systemd-stub-v1 \
    --uki target-dbx-recovery.efi --loader target-loader.efi --event-log target-event-log.bin \
    --current-uki target-current.efi "${esls[@]}" "${dbx_args[@]}" \
    "${cred_args[@]}" >verified-recovery-tuple.json
cmp recovery-tuple.json verified-recovery-tuple.json

python3 - "$state" "$rec_mode" <<'PY'
import hashlib
import base64
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

def unique_fields(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON field: {k}")
        out[k] = v
    return out

def read_nofollow(path, limit=1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise OSError(f"not a bounded regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(limit + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > limit:
        raise OSError(f"oversized file: {path}")
    return raw

def load_json_nofollow(path, limit=1024 * 1024):
    return json.loads(read_nofollow(path, limit).decode("utf-8", errors="strict"),
                      object_pairs_hook=unique_fields)

state = Path(sys.argv[1])
rec_mode = sys.argv[2]
issuer = state / "issuer"
active = state / "active"

enrollment = load_json_nofollow(issuer / "issuer-enrollment.json")
ledger = load_json_nofollow(issuer / "issuer-attempt.json")
sealed_enrollment = load_json_nofollow(state / "enrollment" / "enrollment.json")
boot = bytes.fromhex(Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", ""))
ref = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
assert bytes(enrollment["authorities"]["unseal_policy_ref"]) == ref
assert bytes(sealed_enrollment["policy_ref"]) == ref
assert ledger["state"] == "idle"
budget_cap = 200
budget_path = issuer / "issuer-budget.json"
if os.path.lexists(budget_path):
    bdata = load_json_nofollow(budget_path, 65536)
    rot = bdata.get("rotation_count")
    cap = bdata.get("budget_cap")
    if (
        isinstance(bdata, dict)
        and bdata.get("schema_version") == 1
        and type(rot) is int and rot >= 1
        and type(cap) is int and 200 <= cap <= 10000
        and cap == 200 + rot * 200
    ):
        budget_cap = cap
assert type(ledger["nv_debits"]) is int and ledger["nv_debits"] + 4 <= budget_cap, f"NV budget exhausted ({ledger['nv_debits']} + 4 > {budget_cap})"
for kind in ("anchor", "witness"):
    index = f"0x{enrollment[kind]['index']:08x}"
    assert subprocess.check_output(["tpm2_nvread", "-C", index, index]) == bytes(ledger[kind]["value"])
index = f"0x{enrollment['anchor']['index']:08x}"
public = subprocess.check_output(["tpm2_nvreadpublic", index], text=True)
anchor_name = re.search(r"^\s+name:\s*([0-9a-fA-F]{68})\s*$", public, re.M).group(1)
assert bytes.fromhex(anchor_name)[2:] == bytes(ledger["anchor"]["name"])

anchor_value = bytes(ledger["anchor"]["value"])
approval_path = Path("/boot/approval") / f"{anchor_value.hex()}.bundle"
envelope = load_json_nofollow(approval_path, 1024 * 1024)
approval = json.loads(base64.b64decode(envelope["approval_json_b64"], validate=True),
                      object_pairs_hook=unique_fields)
root = approval["root"]
assert bytes(root["uuid"]) == bytes(sealed_enrollment["root_uuid"])
assert approval["header_bytes"] == enrollment["authorities"]["header_bytes"]
with open(sealed_enrollment["device"], "rb") as device:
    header = device.read(approval["header_bytes"])
assert len(header) == approval["header_bytes"]
assert hashlib.sha256(header).digest() == bytes(root["header_sha256"])

if rec_mode == "idle_unexpected_baseline":
    assert not os.path.lexists(active / "intent.json") and not os.path.lexists(active / "phase.json")
    failed_tx = None
else:
    intent_raw = read_nofollow(active / "intent.json", 1024 * 1024)
    intent_obj = json.loads(intent_raw.decode("utf-8", errors="strict"),
                            object_pairs_hook=unique_fields)
    assert intent_obj["root"] == root
    phase_obj = load_json_nofollow(active / "phase.json", 65536)
    ownership_path = active / "migration-ownership.json"
    ownership_obj = load_json_nofollow(ownership_path, 65536) if os.path.lexists(ownership_path) else None
    dbx_path = active / "target-dbx.esl"
    upd_path = active / "target-dbx-update.bin"
    failed_tx = {
        "intent_sha256": list(hashlib.sha256(intent_raw).digest()),
        "manifest": intent_obj["manifest"],
        "intent_schema_version": intent_obj["schema_version"],
        "phase": phase_obj["phase"],
        "migration_ownership": ownership_obj["ownership"] if ownership_obj is not None else None,
        "target_dbx_sha256": list(hashlib.sha256(read_nofollow(dbx_path, 4 * 1024 * 1024)).digest()) if os.path.lexists(dbx_path) else None,
        "dbx_update_sha256": (
            ownership_obj["dbx_update_sha256"]
            if ownership_obj is not None
            else (list(hashlib.sha256(read_nofollow(upd_path, 4 * 1024 * 1024)).digest()) if os.path.lexists(upd_path) else None)
        ),
    }

Path("anchor-name").write_text(anchor_name)
Path("anchor-index").write_text(index)
Path("anchor-auth-policy").write_text(bytes(enrollment["anchor"]["authorization_policy"]).hex())
Path("live-anchor.bin").write_bytes(bytes(ledger["anchor"]["value"]))
Path("boot-id.bin").write_bytes(boot)
Path("prod-template.json").write_text(json.dumps({"authorities": enrollment["authorities"]}))
Path("recovery-context.json").write_text(json.dumps({
    "mode": rec_mode,
    "root": root,
    "predecessor_generation": ledger["generation"],
    "predecessor_witness": ledger["witness"]["value"],
    "ledger_enrollment": ledger["enrollment"],
    "witness_index": enrollment["witness"]["index"],
    "witness_auth_policy": enrollment["witness"]["authorization_policy"],
    "witness_name": ledger["witness"]["name"],
    "failed_transaction": failed_tx,
}))
print(f"Recovery context verified at generation={ledger['generation']} debits={ledger['nv_debits']} mode={rec_mode}")
PY

python3 "$scripts/native-production-bundle.py" recovery-review --recovery-mode "$rec_mode" \
    --work-dir . --bundle-dir bundle \
    --anchor-name "$(cat anchor-name)" --anchor-index "$(cat anchor-index)" \
    --nv-auth-policy "$(cat anchor-auth-policy)"
cleanup_work=0
