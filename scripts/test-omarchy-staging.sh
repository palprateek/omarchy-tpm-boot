#!/usr/bin/env bash
# Isolated verification of the Omarchy staging/commit prototype contract.
set -euo pipefail
umask 077

if [[ "$EUID" == 0 ]]; then
    echo "Run this test as an unprivileged user." >&2
    exit 1
fi

: "${OMAFAZE_HELPER:?Path to omafaze-disk binary}"
: "${OMAFAZE_GUEST_KERNEL:?Path to a readable kernel image outside /boot}"
: "${OMAFAZE_GUEST_TOOLS:?Path to verified efitools/mtools extraction}"

helper=$(realpath -e -- "$OMAFAZE_HELPER")
kernel=$(realpath -e -- "$OMAFAZE_GUEST_KERNEL")
guest_tools=$(realpath -e -- "$OMAFAZE_GUEST_TOOLS")
script_dir=$(dirname "$(realpath "$0")")
proto="$script_dir/omarchy-staging-prototype.sh"

work=$(mktemp -d /tmp/opencode/omafaze-omarchy-proto.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT

export PATH="$guest_tools/usr/bin:$PATH"
export OMARCHY_BOOT_TEST=1
export OMARCHY_BOOT_STORE="$work/store"
export OMARCHY_BOOT_ESP="$work/esp"
export OMARCHY_BOOT_XBOOTLDR="$work/esp"
export OMARCHY_BOOT_LOCK="$work/locks/omarchy-boot.lock"
export OMAFAZE_OUTER_LOCK="$work/locks/transaction.lock"
export OMARCHY_BOOT_LIVE_ROOT="$work/live-root"
export OMARCHY_BOOT_MACHINE_ID="$work/machine-id"
export OMARCHY_BOOT_SIGNED_LOADER="$work/bootx64.efi"
export OMARCHY_BOOT_DB_ESL="$work/db.esl"
export OMARCHY_BOOT_AUTHORITY_ESL="$work/db.esl"

mkdir -p "$OMARCHY_BOOT_STORE"/{images,current,previous,keys,staged,restore} \
    "$OMARCHY_BOOT_ESP"/{EFI/Linux,loader} "$OMARCHY_BOOT_LIVE_ROOT/.snapshots/10/snapshot"
printf '0123456789abcdef0123456789abcdef\n' >"$OMARCHY_BOOT_MACHINE_ID"
cat >"$work/openssl.cnf" <<'CONF'
[req]
distinguished_name=dn
[dn]
CONF
openssl req -config "$work/openssl.cnf" -new -x509 -newkey rsa:2048 -nodes \
    -subj /CN=Omarchy-proto-test -keyout "$OMARCHY_BOOT_STORE/keys/db.key" \
    -out "$OMARCHY_BOOT_STORE/keys/db.crt" -days 1 >/dev/null 2>&1
cert-to-efi-sig-list "$OMARCHY_BOOT_STORE/keys/db.crt" "$work/db.esl"
sbsign --key "$OMARCHY_BOOT_STORE/keys/db.key" --cert "$OMARCHY_BOOT_STORE/keys/db.crt" \
    --output "$OMARCHY_BOOT_SIGNED_LOADER" /usr/lib/systemd/boot/efi/systemd-bootx64.efi >/dev/null 2>&1

# Seed previous active image + snapshot 10 pinned to it.
old_img="linux-omarchy-old000000001"
mkdir -p "$OMARCHY_BOOT_STORE/images/$old_img"
cp "$kernel" "$OMARCHY_BOOT_STORE/images/$old_img/vmlinuz"
printf 'old-initrd\n' >"$OMARCHY_BOOT_STORE/images/$old_img/initramfs.img"
printf 'PKGBASE=linux-omarchy\nKVER=7.3.6-11-omarchy\nCMDLINE=root=/dev/mapper/root rw quiet\n' \
    >"$OMARCHY_BOOT_STORE/images/$old_img/manifest"
ln -sfn "../images/$old_img" "$OMARCHY_BOOT_STORE/previous/linux-omarchy"
printf '%s\n' "$old_img" >"$OMARCHY_BOOT_LIVE_ROOT/.snapshots/10/omarchy-boot-image"
old_payload_hex=$(printf 'old-entry-payload\n' | sha256sum | cut -d' ' -f1)
old_entry="omafaze-${old_payload_hex}.efi"
printf 'old-entry-payload\n' >"$OMARCHY_BOOT_ESP/EFI/Linux/$old_entry"
printf 'default %s\neditor no\n' "$old_entry" >"$OMARCHY_BOOT_ESP/loader/loader.conf"
printf 'preferred=linux-omarchy\n' >"$OMARCHY_BOOT_STORE/state"

# Stage a new candidate image.
new_img="linux-omarchy-new000000002"
mkdir -p "$OMARCHY_BOOT_STORE/images/$new_img"
cp "$kernel" "$OMARCHY_BOOT_STORE/images/$new_img/vmlinuz"
printf 'new-initrd\n' >"$OMARCHY_BOOT_STORE/images/$new_img/initramfs.img"
printf 'PKGBASE=linux-omarchy\nKVER=7.3.6-11-omarchy\nCMDLINE=root=/dev/mapper/root rw quiet\n' \
    >"$OMARCHY_BOOT_STORE/images/$new_img/manifest"
ln -sfn "../images/$new_img" "$OMARCHY_BOOT_STORE/current/linux-omarchy"

bash "$proto" stage --receipt "$work/receipt.json"
# Stage must leave live loader.conf and live EFI/Linux default untouched, and name candidate using unified omafaze-<sha256>.efi owner.
grep -qx "default $old_entry" "$OMARCHY_BOOT_ESP/loader/loader.conf"
staged_uki=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uki_path"])' "$work/receipt.json")
new_entry=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["entry_id"])' "$work/receipt.json")
new_hex=$(python3 -c 'import json,sys; print(bytes(json.load(open(sys.argv[1]))["uki_sha256"]).hex())' "$work/receipt.json")
[[ "$new_entry" == "omafaze-${new_hex}.efi" ]]
[[ ! -e "$OMARCHY_BOOT_ESP/EFI/Linux/$new_entry" ]]

# Compute prospective unlock tuple directly from final staged signed UKI bytes.
"$helper" prospective-tuple \
    --uki "$staged_uki" \
    --loader "$OMARCHY_BOOT_SIGNED_LOADER" \
    --pk-esl "$work/db.esl" --kek-esl "$work/db.esl" --db-esl "$work/db.esl" --authority-esl "$work/db.esl" \
    >"$work/prospective.json"

tr_anchor_hex=$(python3 -c 'print("01"*32)')
fn_anchor_hex=$(python3 -c 'print("02"*32)')
mkdir -p "$work/bundles" "$work/status"
python3 - "$work/receipt.json" "$work/prospective.json" "$work/bundles" "$work/status" "$tr_anchor_hex" "$fn_anchor_hex" <<'PY'
import base64, json, pathlib, sys

receipt = json.loads(pathlib.Path(sys.argv[1]).read_text())
prosp = json.loads(pathlib.Path(sys.argv[2]).read_text())
bundles = pathlib.Path(sys.argv[3])
status_dir = pathlib.Path(sys.argv[4])
tr_hex, fn_hex = sys.argv[5], sys.argv[6]
sha = receipt["uki_sha256"]
base = {
    "schema_version": 1,
    "candidate": prosp["tuple"],
    "artifacts_sha256": sha,
    "root": {"uuid": [2]*16, "slot": 1, "header_sha256": [3]*32},
    "header_bytes": 16*1024*1024,
}
old_tuple = {"values": [[9]*32 for _ in range(4)]}
for hex_id, old_val in [(tr_hex, old_tuple), (fn_hex, None)]:
    obj = dict(base, anchor=list(bytes.fromhex(hex_id)), old=old_val)
    raw = json.dumps(obj).encode()
    env = {
        "schema_version": 1,
        "approval_json_b64": base64.b64encode(raw).decode(),
        "metadata_sig_b64": base64.b64encode(b"sig").decode(),
        "policy_sig_b64": base64.b64encode(b"sig").decode(),
    }
    (bundles / f"{hex_id}.bundle").write_text(json.dumps(env))

(bundles / "wrong-anchor.bundle").write_bytes((bundles / f"{tr_hex}.bundle").read_bytes())
(status_dir / "predecessor.json").write_text(json.dumps({
    "phase": "transition_intent",
    "anchor_position": "predecessor",
    "phase_consistent": False,
    "handoff_consistent": None,
}))
(status_dir / "transition.json").write_text(json.dumps({
    "phase": "awaiting_boot",
    "anchor_position": "transition",
    "phase_consistent": True,
    "handoff_consistent": False,
}))
(status_dir / "final.json").write_text(json.dumps({
    "phase": "finalization_intent",
    "anchor_position": "final",
    "phase_consistent": True,
    "handoff_consistent": True,
}))
PY

# 1. Commit without TPM transition status must fail (even if legacy env flag were set).
if OMAFAZE_TRANSITION_COMMITTED=1 bash "$proto" commit --receipt "$work/receipt.json" \
    --bundle "$work/bundles/${tr_anchor_hex}.bundle" \
    --rollout-status "$work/status/predecessor.json" 2>/dev/null; then
    echo "Commit succeeded without TPM transition status" >&2
    exit 1
fi

# 1b. Commit with non-matching anchor bundle name must fail.
if bash "$proto" commit --receipt "$work/receipt.json" \
    --bundle "$work/bundles/wrong-anchor.bundle" \
    --rollout-status "$work/status/transition.json" 2>/dev/null; then
    echo "Commit accepted non-anchor bundle filename" >&2
    exit 1
fi

# 2. Commit after a snapshot pin mutation (generation drift) must fail!
mkdir -p "$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11/snapshot"
printf '%s\n' "$new_img" >"$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11/omarchy-boot-image"
if bash "$proto" commit --receipt "$work/receipt.json" \
    --bundle "$work/bundles/${tr_anchor_hex}.bundle" \
    --rollout-status "$work/status/transition.json" 2>/dev/null; then
    echo "Commit succeeded across snapshot generation drift" >&2
    exit 1
fi
rm -rf "$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11"

# 3. Valid commit publishes anchor bundle + unified UKI and updates loader.conf while retaining previous UKI until finalize.
bash "$proto" commit --receipt "$work/receipt.json" \
    --bundle "$work/bundles/${tr_anchor_hex}.bundle" \
    --rollout-status "$work/status/transition.json"
grep -qx "default $new_entry" "$OMARCHY_BOOT_ESP/loader/loader.conf"
grep -qx 'editor no' "$OMARCHY_BOOT_ESP/loader/loader.conf"
[[ -f "$OMARCHY_BOOT_ESP/EFI/Linux/$old_entry" ]]
[[ -f "$OMARCHY_BOOT_ESP/EFI/Linux/$new_entry" ]]
[[ -f "$OMARCHY_BOOT_ESP/approval/${tr_anchor_hex}.bundle" ]]
[[ ! -e "$OMARCHY_BOOT_ESP/approval/approval.json" ]]

# 3b. Finalize before final TPM anchor and verified boot handoff must fail.
if OMAFAZE_FINALIZATION_COMMITTED=1 bash "$proto" finalize --receipt "$work/receipt.json" \
    --bundle "$work/bundles/${fn_anchor_hex}.bundle" \
    --rollout-status "$work/status/transition.json" 2>/dev/null; then
    echo "Finalize succeeded before final anchor and verified boot handoff" >&2
    exit 1
fi

# 4. Finalize publishes final anchor bundle, drops superseded default, and classifies obsolete snapshot 10 as recovery-only.
bash "$proto" finalize --receipt "$work/receipt.json" \
    --bundle "$work/bundles/${fn_anchor_hex}.bundle" \
    --rollout-status "$work/status/final.json"
[[ ! -e "$OMARCHY_BOOT_ESP/EFI/Linux/$old_entry" ]]
[[ -f "$OMARCHY_BOOT_ESP/approval/${fn_anchor_hex}.bundle" ]]
[[ ! -e "$OMARCHY_BOOT_ESP/approval/approval.json" ]]
python3 - "$OMARCHY_BOOT_STORE/snapshot-policy.json" "$old_img" <<'PY'
import json, pathlib, sys
pol = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert pol["auto_tpm_approved"] == []
assert pol["recovery_only"] == [{"number": 10, "image_id": sys.argv[2]}]
PY

# 5. Cancel cleans up staged artifact without touching loader.conf.
bash "$proto" stage --receipt "$work/receipt2.json"
bash "$proto" cancel --receipt "$work/receipt2.json"
grep -qx "default $new_entry" "$OMARCHY_BOOT_ESP/loader/loader.conf"

# 6. Host path guard and receipt traversal checks fail closed.
if OMARCHY_BOOT_ESP="/tmp/../boot" bash "$proto" stage --receipt "$work/bad.json" 2>/dev/null; then
    echo "Prototype failed to block non-canonical /boot path" >&2
    exit 1
fi
python3 - "$work/receipt.json" "$work/bad-receipt.json" <<'PY'
import json, pathlib, sys
rec = json.loads(pathlib.Path(sys.argv[1]).read_text())
rec["stage_id"] = "../../escape"
pathlib.Path(sys.argv[2]).write_text(json.dumps(rec))
PY
if bash "$proto" cancel --receipt "$work/bad-receipt.json" 2>/dev/null; then
    echo "Prototype allowed stage_id traversal in cancel" >&2
    exit 1
fi

echo "PASS: Omarchy staging prototype contract verified."
