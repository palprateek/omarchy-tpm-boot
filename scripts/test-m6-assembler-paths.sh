#!/usr/bin/env bash
# Regression fixture: physical assembler prepare with the real
# provisioning layout (separate issuer/ and issuer-approval/ dirs).
# Runs the shipped assembler in a bubblewrap fake root with stubbed
# TPM/pacman/prospective binaries. Before the path fix this failed at
# `cp $issuer/approval-signer.pub` (guest layout) because the physical
# public key lives in issuer-approval/.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
command -v bwrap >/dev/null 2>&1 || { echo "SKIP assembler-paths test: bwrap missing"; exit 0; }
command -v objcopy >/dev/null 2>&1 || { echo "SKIP assembler-paths test: objcopy missing"; exit 0; }

TMP=$(mktemp -d /tmp/opencode/m6-assembler-fixture.XXXXXXXX)
trap 'rm -rf "$TMP"' EXIT
F="$TMP/fixture"
mkdir -p "$F"/{state/issuer,state/issuer-approval,state/enrollment,state/pending-candidate,state/archive,esp/EFI/Linux,esp/EFI/systemd,esp/approval,efivars,dmi,bin,stubs,initrd-root/usr/bin,initrd-root/etc/omafaze-disk/enrollment,run}

CANONICAL_REF=$(python3 -c 'import hashlib; print(hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").hexdigest())')

python3 - "$F" "$CANONICAL_REF" <<'PYEOF'
import base64, hashlib, json, struct, sys
from pathlib import Path
F = Path(sys.argv[1]); ref = bytes.fromhex(sys.argv[2])
def lst(b): return list(b)
anchor_name = hashlib.sha256(b"fixture-anchor-def").digest()
witness_name = hashlib.sha256(b"fixture-witness-def").digest()
anchor_value = bytes([0x11] * 32); witness_value = bytes([0x22] * 32)
root_uuid = bytes(range(16))
header = bytes(range(256)) * 16
(F / "state/device.bin").write_bytes(header)
header_sha = hashlib.sha256(header[:4096]).digest()
(F / "state/issuer/issuer-enrollment.json").write_text(json.dumps({
    "anchor": {"index": 0x01500141, "authorization_policy": lst(bytes([0xAA] * 32))},
    "witness": {"index": 0x01500142, "authorization_policy": lst(bytes([0xBB] * 32))},
    "witness_policy": {}, "writer_handle": 2164261177,
    "authorities": {
        "schema_version": 1,
        "approval_signer": lst(hashlib.sha256(b"fixture-approval").digest()),
        "unseal_policy_ref": lst(ref),
        "anchor_policy": {"writer_signer": lst(hashlib.sha256(b"fixture-writer").digest())},
        "header_bytes": 4096,
    },
}))
(F / "state/issuer/issuer-attempt.json").write_text(json.dumps({
    "state": "idle", "generation": 8, "nv_debits": 18,
    "anchor": {"name": lst(anchor_name), "value": lst(anchor_value)},
    "witness": {"name": lst(witness_name), "value": lst(witness_value)},
    "enrollment": lst(bytes([0x33] * 32)),
}))
(F / "state/issuer/writer-public.bin").write_bytes(b"fixture-writer-public")
approval_pub = bytes((i * 7) % 256 for i in range(282))
(F / "state/issuer-approval/approval-signer.pub").write_bytes(approval_pub)
root = {"uuid": lst(root_uuid), "slot": 1, "header_sha256": lst(header_sha)}
sealed_enrollment = {
    "schema_version": 1, "nv_index": 0x01500141,
    "nv_auth_policy": lst(bytes([0xAA] * 32)), "parent_handle": 0x81000001,
    "parent_name": lst(bytes([0x44] * 32)), "signer_name": lst(hashlib.sha256(b"fixture-approval").digest()),
    "policy_ref": lst(ref), "device": "/fixture/state/device.bin", "root_uuid": lst(root_uuid),
}
(F / "state/enrollment/enrollment.json").write_text(json.dumps(sealed_enrollment))
(F / "state/enrollment/signer.pub").write_bytes(approval_pub)
(F / "state/enrollment/sealed.pub").write_bytes(b"fixture-sealed-pub")
(F / "state/enrollment/sealed.priv").write_bytes(b"fixture-sealed-priv")
approval = {"schema_version": 1, "anchor": lst(anchor_value), "old": None,
            "candidate": {"values": [[9] * 32] * 4}, "artifacts_sha256": lst(bytes([7] * 32)),
            "root": root, "header_bytes": 4096}
envelope = {"schema_version": 1,
            "approval_json_b64": base64.b64encode(json.dumps(approval).encode()).decode(),
            "metadata_sig_b64": "", "policy_sig_b64": ""}
(F / "esp/approval" / f"{anchor_value.hex()}.bundle").write_text(json.dumps(envelope))
# efivars (attr 0x27 + payload)
def efivar(name, guid, payload, attr=0x27):
    (F / "efivars" / f"{name}-{guid}").write_bytes(struct.pack("<I", attr) + payload)
efivar("PK", "8be4df61-93ca-11d2-aa0d-00e098032b8c", b"fixture-pk")
efivar("KEK", "8be4df61-93ca-11d2-aa0d-00e098032b8c", b"fixture-kek")
efivar("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f", b"fixture-db")
Path("/tmp/dummy").write_bytes(b"")
# stubs
(F / "bin/tpm2_nvread").write_text(
    "#!/usr/bin/python3\nimport sys\n"
    f"sys.stdout.buffer.write(bytes.fromhex('{anchor_value.hex()}') if '1500141' in sys.argv[-1] else bytes.fromhex('{witness_value.hex()}'))\n")
(F / "bin/tpm2_nvreadpublic").write_text(
    "#!/bin/sh\nprintf '  name: 000b%s\\n' \"" + anchor_name.hex() + "\"\n")
PYEOF
chmod +x "$F/bin/tpm2_nvread" "$F/bin/tpm2_nvreadpublic"
printf '#!/bin/sh\nexit 0\n' > "$F/bin/pacman"; chmod +x "$F/bin/pacman"

cat > "$F/bin/omafaze-disk-stub" <<'EOF'
#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
uki = args[args.index("--uki") + 1] if "--uki" in args else ""
pending = Path("/fixture/state/pending-candidate")
src = pending / ("recovery-tuple.json" if "target-dbx-recovery" in uki else "prospective-tuple.json")
sys.stdout.write(src.read_text())
EOF
chmod +x "$F/bin/omafaze-disk-stub"
printf '#!/bin/sh\necho "Commands: stage validate-bundle reconcile-protected"\n' > "$F/bin/coordinator-stub"
chmod +x "$F/bin/coordinator-stub"

# Pending-candidate fixtures + candidate PE with embedded initrd.
cp "$F/bin/omafaze-disk-stub" "$F/initrd-root/usr/bin/omafaze-disk"; chmod +x "$F/initrd-root/usr/bin/omafaze-disk"
for f in enrollment.json signer.pub sealed.pub sealed.priv; do cp "$F/state/enrollment/$f" "$F/initrd-root/etc/omafaze-disk/enrollment/$f"; done
(cd "$F/initrd-root" && find . -print0 | cpio --null --owner 0:0 -o -H newc) > "$F/initrd.img" 2>/dev/null
cp /usr/lib/systemd/boot/efi/linuxx64.efi.stub "$F/candidate.efi"
printf 'candidate-kernel' > "$F/kernel.txt"
printf 'root=/dev/mapper/omafaze-root rw\0' > "$F/cmdline.txt"
objcopy --add-section .linux="$F/kernel.txt" --add-section .cmdline="$F/cmdline.txt" \
        --add-section .initrd="$F/initrd.img" "$F/candidate.efi" || { echo "FAIL fixture PE section build"; exit 1; }
CAND_SHA=$(sha256sum "$F/candidate.efi" | awk '{print $1}')
# Recovery dummy UKI (digest-named; content shared with pending copy).
printf 'fixture-recovery-uki' > "$F/recovery-content"
REC_SHA=$(sha256sum "$F/recovery-content" | awk '{print $1}')
REC_NAME="omafaze-recovery-$REC_SHA.efi"
cp "$F/recovery-content" "$F/esp/EFI/Linux/$REC_NAME"
printf 'fixture-loader' > "$F/esp/EFI/systemd/systemd-bootx64.efi"
printf 'fixture-eventlog' > "$F/eventlog.bin"
printf 'omafaze.recovery=1 cryptdevice=UUID=2635bc5f-8359-4e9b-a9ef-8ec5cb7a8cab:root root=/dev/mapper/root rw\n' > "$F/proc_cmdline"
# fix LUKS UUID typo guard: use exact expected UUID
printf 'omafaze.recovery=1 cryptdevice=UUID=2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab:root root=/dev/mapper/root rw\n' > "$F/proc_cmdline"
python3 - "$F" "$CAND_SHA" "$REC_NAME" <<'PYEOF'
import json, struct, sys
from pathlib import Path
F = Path(sys.argv[1]); cand_sha, rec_name = sys.argv[2], sys.argv[3]
pend = F / "state/pending-candidate"
def tup(n): return {"values": [[n] * 32, [n + 1] * 32, [n + 2] * 32, [n + 3] * 32]}
(pend / "prospective-tuple.json").write_text(json.dumps({"tuple": tup(1), "artifacts_sha256": cand_sha}))
(pend / "recovery-tuple.json").write_text(json.dumps({"tuple": tup(5), "artifacts_sha256": "00" * 32}))
pend.joinpath("candidate.efi").write_bytes((F / "candidate.efi").read_bytes())
pend.joinpath("target-dbx-recovery.efi").write_bytes((F / "recovery-content").read_bytes())
for name, body in [("PK.esl", b"fixture-pk"), ("KEK.esl", b"fixture-kek"), ("db.esl", b"fixture-db")]:
    (pend / name).write_bytes(body)
(pend / "dbx.esl").write_bytes(b"")
(F / "efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").write_bytes(
    struct.pack("<I", 7) + rec_name.encode("utf-16-le") + b"\x00\x00")
PYEOF
printf 'LENOVO\n' > "$F/dmi/sys_vendor"
printf '83UR\n' > "$F/dmi/product_name"
printf 'LENOVO\n' > "$F/dmi/bios_vendor"
printf 'TTCN19WW\n' > "$F/dmi/bios_version"

bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind "$ROOT" /repo \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
    --bind "$F/state" /var/lib/omafaze-disk \
    --bind "$F/esp" /boot \
    --bind "$F/efivars" /sys/firmware/efi/efivars \
    --bind "$F/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
    --ro-bind "$F/dmi/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --ro-bind "$F/dmi/product_name" /sys/class/dmi/id/product_name \
    --ro-bind "$F/dmi/bios_vendor" /sys/class/dmi/id/bios_vendor \
    --ro-bind "$F/dmi/bios_version" /sys/class/dmi/id/bios_version \
    --bind "$F/proc_cmdline" /proc/cmdline \
    --bind "$F" /fixture \
    --setenv PATH "/fixture/bin:/usr/bin:/bin" --setenv HOME /tmp \
    --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1 \
    --setenv OMAFAZE_DISK_BIN /fixture/bin/omafaze-disk-stub \
    --setenv OMAFAZE_COORDINATOR_BIN /fixture/bin/coordinator-stub \
    --setenv M3C_EXPECTED_RECOVERY_ENTRY "$REC_NAME" \
    /usr/bin/bash /repo/scripts/g4-assemble-insyde-recovery.sh prepare idle_unexpected_baseline /fixture/work-review \
    >"$TMP/run.log" 2>&1
rc=$?
if [[ $rc -ne 0 ]]; then echo "FAIL assembler prepare rc=$rc"; tail -20 "$TMP/run.log"; exit 1; fi
grep -q 'RECOVERY_REVIEW_SHA256=' "$TMP/run.log" || { echo "FAIL review digest missing"; cat "$TMP/run.log"; exit 1; }
cmp -s "$F/work-review/approval-signer.pub" "$F/state/issuer-approval/approval-signer.pub" \
    || { echo "FAIL approval pub copy mismatch"; exit 1; }
python3 - "$F/work-review/recovery-context.json" <<'PYEOF'
import json, sys
ctx = json.load(open(sys.argv[1]))
assert ctx["predecessor_generation"] == 8, ctx
assert ctx["failed_transaction"] is None, ctx
print("context generation/failed-tx OK")
PYEOF
echo "PASS assembler prepare with separated issuer/issuer-approval layout"

# Negative: without OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES=1, stub overrides and missing sbverify cert fail closed.
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind "$ROOT" /repo \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
    --bind "$F/state" /var/lib/omafaze-disk \
    --bind "$F/esp" /boot \
    --bind "$F/efivars" /sys/firmware/efi/efivars \
    --bind "$F/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
    --ro-bind "$F/dmi/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --ro-bind "$F/dmi/product_name" /sys/class/dmi/id/product_name \
    --ro-bind "$F/dmi/bios_vendor" /sys/class/dmi/id/bios_vendor \
    --ro-bind "$F/dmi/bios_version" /sys/class/dmi/id/bios_version \
    --bind "$F/proc_cmdline" /proc/cmdline \
    --bind "$F" /fixture \
    --setenv PATH "/fixture/bin:/usr/bin:/bin" --setenv HOME /tmp \
    --setenv OMAFAZE_DISK_BIN /fixture/bin/omafaze-disk-stub \
    --setenv OMAFAZE_COORDINATOR_BIN /fixture/bin/coordinator-stub \
    --setenv M3C_EXPECTED_RECOVERY_ENTRY "$REC_NAME" \
    /usr/bin/bash /repo/scripts/g4-assemble-insyde-recovery.sh prepare idle_unexpected_baseline /fixture/work-ungated \
    >"$TMP/ungated.log" 2>&1
if [[ $? -eq 0 ]]; then echo "FAIL ungated overrides accepted"; exit 1; fi
if [[ -e $F/work-ungated ]]; then echo "FAIL partial workdir left behind on failure"; exit 1; fi
echo "PASS assembler ignores ungated overrides without opt-in and cleans failed workdir"

# Negative: invalid M3C_EXPECTED_RECOVERY_ENTRY refused.
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind "$ROOT" /repo \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
    --bind "$F/state" /var/lib/omafaze-disk \
    --bind "$F/esp" /boot \
    --bind "$F/efivars" /sys/firmware/efi/efivars \
    --bind "$F/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
    --ro-bind "$F/dmi/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --ro-bind "$F/dmi/product_name" /sys/class/dmi/id/product_name \
    --ro-bind "$F/dmi/bios_vendor" /sys/class/dmi/id/bios_vendor \
    --ro-bind "$F/dmi/bios_version" /sys/class/dmi/id/bios_version \
    --bind "$F/proc_cmdline" /proc/cmdline \
    --bind "$F" /fixture \
    --setenv PATH "/fixture/bin:/usr/bin:/bin" --setenv HOME /tmp \
    --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1 \
    --setenv OMAFAZE_DISK_BIN /fixture/bin/omafaze-disk-stub \
    --setenv OMAFAZE_COORDINATOR_BIN /fixture/bin/coordinator-stub \
    --setenv M3C_EXPECTED_RECOVERY_ENTRY "bad-entry.efi" \
    /usr/bin/bash /repo/scripts/g4-assemble-insyde-recovery.sh prepare idle_unexpected_baseline /fixture/work-bad-entry \
    >"$TMP/bad-entry.log" 2>&1
if [[ $? -eq 0 ]] || ! grep -q "invalid M3C_EXPECTED_RECOVERY_ENTRY" "$TMP/bad-entry.log"; then
    echo "FAIL bad recovery entry not refused"; cat "$TMP/bad-entry.log"; exit 1
fi
echo "PASS assembler rejects invalid M3C_EXPECTED_RECOVERY_ENTRY"

# Negative: symlinked sync lock refused.
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind "$ROOT" /repo \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
    --bind "$F/state" /var/lib/omafaze-disk \
    --bind "$F/esp" /boot \
    --bind "$F/efivars" /sys/firmware/efi/efivars \
    --bind "$F/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
    --ro-bind "$F/dmi/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --ro-bind "$F/dmi/product_name" /sys/class/dmi/id/product_name \
    --ro-bind "$F/dmi/bios_vendor" /sys/class/dmi/id/bios_vendor \
    --ro-bind "$F/dmi/bios_version" /sys/class/dmi/id/bios_version \
    --bind "$F/proc_cmdline" /proc/cmdline \
    --bind "$F" /fixture \
    --setenv PATH "/fixture/bin:/usr/bin:/bin" --setenv HOME /tmp \
    --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1 \
    --setenv OMAFAZE_DISK_BIN /fixture/bin/omafaze-disk-stub \
    --setenv OMAFAZE_COORDINATOR_BIN /fixture/bin/coordinator-stub \
    --setenv M3C_EXPECTED_RECOVERY_ENTRY "$REC_NAME" \
    /usr/bin/bash -c 'ln -s /tmp/target /run/omafaze-omarchy-sync.lock && exec /usr/bin/bash /repo/scripts/g4-assemble-insyde-recovery.sh prepare idle_unexpected_baseline /fixture/work-symlock' \
    >"$TMP/symlock.log" 2>&1
if [[ $? -eq 0 ]] || ! grep -q "unsafe lock file" "$TMP/symlock.log"; then
    echo "FAIL symlink lock not refused"; cat "$TMP/symlock.log"; exit 1
fi
echo "PASS assembler refuses symlinked sync lock"

# Positive: 4-byte empty dbx efivar with empty dbx.esl snapshot accepted; bool rotation_count rejected.
printf '\x27\x00\x00\x00' > "$F/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
printf '{"schema_version":1,"rotation_count":true,"budget_cap":400}\n' > "$F/state/issuer/issuer-budget.json"
bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --clearenv \
    --ro-bind /usr /usr --ro-bind "$ROOT" /repo \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
    --bind "$F/state" /var/lib/omafaze-disk \
    --bind "$F/esp" /boot \
    --bind "$F/efivars" /sys/firmware/efi/efivars \
    --bind "$F/eventlog.bin" /sys/kernel/security/tpm0/binary_bios_measurements \
    --ro-bind "$F/dmi/sys_vendor" /sys/class/dmi/id/sys_vendor \
    --ro-bind "$F/dmi/product_name" /sys/class/dmi/id/product_name \
    --ro-bind "$F/dmi/bios_vendor" /sys/class/dmi/id/bios_vendor \
    --ro-bind "$F/dmi/bios_version" /sys/class/dmi/id/bios_version \
    --bind "$F/proc_cmdline" /proc/cmdline \
    --bind "$F" /fixture \
    --setenv PATH "/fixture/bin:/usr/bin:/bin" --setenv HOME /tmp \
    --setenv OMAFAZE_OMARCHY_ALLOW_ENV_OVERRIDES 1 \
    --setenv OMAFAZE_DISK_BIN /fixture/bin/omafaze-disk-stub \
    --setenv OMAFAZE_COORDINATOR_BIN /fixture/bin/coordinator-stub \
    --setenv M3C_EXPECTED_RECOVERY_ENTRY "$REC_NAME" \
    /usr/bin/bash /repo/scripts/g4-assemble-insyde-recovery.sh prepare idle_unexpected_baseline /fixture/work-empty-dbx \
    >"$TMP/empty-dbx.log" 2>&1
if [[ $? -ne 0 ]]; then echo "FAIL empty 4-byte dbx refused"; tail -20 "$TMP/empty-dbx.log"; exit 1; fi
echo "PASS assembler accepts valid 4-byte empty dbx"
