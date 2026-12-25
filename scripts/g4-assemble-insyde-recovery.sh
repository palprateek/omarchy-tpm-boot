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

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib-efivar-db.sh
source "$scripts/lib-efivar-db.sh"
[[ $# -ge 1 && $EUID == 0 ]] && efivar_db_insyde_trusted || usage
pacman -Q omafaze-disk-integration >/dev/null
DISK_BIN="${OMAFAZE_DISK_BIN:-/usr/bin/omafaze-disk}"
COORD_BIN="${OMAFAZE_COORDINATOR_BIN:-/usr/bin/omafaze-coordinator}"
"$COORD_BIN" --help 2>/dev/null | grep -q 'validate-bundle' || {
    echo "Expected production coordinator binary" >&2
    exit 1
}
EXPECTED_RECOVERY_ENTRY="${M3C_EXPECTED_RECOVERY_ENTRY:-omafaze-recovery-012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d.efi}"
case "$1" in
    authorize)
        [[ $# == 4 && $4 =~ ^[0-9a-f]{64}$ ]] || usage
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
mkdir -- "$3"
cd -- "$3"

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

entry=$(tail -c +5 "$efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f" | tr -d '\000')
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
for pair in "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c:PK.esl" \
            "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c:KEK.esl" \
            "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f:db.esl"; do
    v=${pair%%:*}
    f=${pair##*:}
    cmp <(tail -c +5 "$efivars/$v") "$f"
done
if [[ -e $efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f ]]; then
    cmp <(tail -c +5 "$efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f") dbx.esl
else
    [[ ! -s dbx.esl ]]
fi

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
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
import re
import subprocess
import sys
from pathlib import Path

state = Path(sys.argv[1])
rec_mode = sys.argv[2]
issuer = state / "issuer"
active = state / "active"

enrollment = json.loads((issuer / "issuer-enrollment.json").read_text())
ledger = json.loads((issuer / "issuer-attempt.json").read_text())
sealed_enrollment = json.loads((state / "enrollment" / "enrollment.json").read_text())
boot = bytes.fromhex(Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", ""))
ref = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
assert bytes(enrollment["authorities"]["unseal_policy_ref"]) == ref
assert bytes(sealed_enrollment["policy_ref"]) == ref
assert ledger["state"] == "idle"
budget_cap = 200
budget_path = issuer / "issuer-budget.json"
if budget_path.is_file() and not budget_path.is_symlink():
    bdata = json.loads(budget_path.read_text())
    rot = bdata.get("rotation_count")
    cap = bdata.get("budget_cap")
    if (
        isinstance(bdata, dict)
        and bdata.get("schema_version") == 1
        and isinstance(rot, int) and rot >= 1
        and isinstance(cap, int) and 200 <= cap <= 10000
        and cap == 200 + rot * 200
    ):
        budget_cap = cap
assert int(ledger["nv_debits"]) + 4 <= budget_cap, f"NV budget exhausted ({ledger['nv_debits']} + 4 > {budget_cap})"
for kind in ("anchor", "witness"):
    index = f"0x{enrollment[kind]['index']:08x}"
    assert subprocess.check_output(["tpm2_nvread", "-C", index, index]) == bytes(ledger[kind]["value"])
index = f"0x{enrollment['anchor']['index']:08x}"
public = subprocess.check_output(["tpm2_nvreadpublic", index], text=True)
anchor_name = re.search(r"^\s+name:\s*([0-9a-fA-F]{68})\s*$", public, re.M).group(1)
assert bytes.fromhex(anchor_name)[2:] == bytes(ledger["anchor"]["name"])

anchor_value = bytes(ledger["anchor"]["value"])
approval_path = Path("/boot/approval") / f"{anchor_value.hex()}.bundle"
envelope = json.loads(approval_path.read_bytes())
approval = json.loads(base64.b64decode(envelope["approval_json_b64"], validate=True))
root = approval["root"]
assert bytes(root["uuid"]) == bytes(sealed_enrollment["root_uuid"])
assert approval["header_bytes"] == enrollment["authorities"]["header_bytes"]
with open(sealed_enrollment["device"], "rb") as device:
    header = device.read(approval["header_bytes"])
assert len(header) == approval["header_bytes"]
assert hashlib.sha256(header).digest() == bytes(root["header_sha256"])

if rec_mode == "idle_unexpected_baseline":
    assert not (active / "intent.json").exists() and not (active / "phase.json").exists()
    failed_tx = None
else:
    intent_raw = (active / "intent.json").read_bytes()
    intent_obj = json.loads(intent_raw)
    assert intent_obj["root"] == root
    phase_obj = json.loads((active / "phase.json").read_text())
    ownership_path = active / "migration-ownership.json"
    ownership_obj = json.loads(ownership_path.read_text()) if ownership_path.exists() else None
    dbx_path = active / "target-dbx.esl"
    upd_path = active / "target-dbx-update.bin"
    failed_tx = {
        "intent_sha256": list(hashlib.sha256(intent_raw).digest()),
        "manifest": intent_obj["manifest"],
        "intent_schema_version": intent_obj["schema_version"],
        "phase": phase_obj["phase"],
        "migration_ownership": ownership_obj["ownership"] if ownership_obj is not None else None,
        "target_dbx_sha256": list(hashlib.sha256(dbx_path.read_bytes()).digest()) if dbx_path.exists() else None,
        "dbx_update_sha256": (
            ownership_obj["dbx_update_sha256"]
            if ownership_obj is not None
            else (list(hashlib.sha256(upd_path.read_bytes()).digest()) if upd_path.exists() else None)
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
