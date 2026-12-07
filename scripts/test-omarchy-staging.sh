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
printf 'old-entry-payload\n' >"$OMARCHY_BOOT_ESP/EFI/Linux/omarchy-01234567-$old_img.efi"
printf 'default omarchy-01234567-%s.efi\neditor no\n' "$old_img" >"$OMARCHY_BOOT_ESP/loader/loader.conf"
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
# Stage must leave live loader.conf and live EFI/Linux default untouched.
grep -qx "default omarchy-01234567-$old_img.efi" "$OMARCHY_BOOT_ESP/loader/loader.conf"
staged_uki=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uki_path"])' "$work/receipt.json")
[[ ! -e "$OMARCHY_BOOT_ESP/EFI/Linux/omarchy-01234567-$new_img.efi" ]]

# Compute prospective unlock tuple directly from final staged signed UKI bytes.
"$helper" prospective-tuple \
    --uki "$staged_uki" \
    --loader "$OMARCHY_BOOT_SIGNED_LOADER" \
    --pk-esl "$work/db.esl" --kek-esl "$work/db.esl" --db-esl "$work/db.esl" --authority-esl "$work/db.esl" \
    >"$work/prospective.json"

mkdir -p "$work/tr-approval" "$work/fn-approval"
python3 - "$work/receipt.json" "$work/prospective.json" "$work/tr-approval" "$work/fn-approval" <<'PY'
import json, pathlib, sys
receipt = json.loads(pathlib.Path(sys.argv[1]).read_text())
prosp = json.loads(pathlib.Path(sys.argv[2]).read_text())
sha = receipt["uki_sha256"]
base = {
    "schema_version": 1,
    "anchor": [1]*32,
    "candidate": prosp["tuple"],
    "artifacts_sha256": sha,
    "root": {"uuid": [2]*16, "slot": 1, "header_sha256": [3]*32},
    "header_bytes": 16*1024*1024,
}
for dir_path, old_val in [(sys.argv[3], prosp["tuple"]), (sys.argv[4], None)]:
    d = pathlib.Path(dir_path)
    obj = dict(base, old=old_val)
    (d / "approval.json").write_text(json.dumps(obj))
    (d / "metadata.sig").write_bytes(b"sig")
    (d / "policy.sig").write_bytes(b"sig")
PY

# 1. Commit without TPM transition must fail.
if OMAFAZE_TRANSITION_COMMITTED=0 bash "$proto" commit --receipt "$work/receipt.json" --approval-dir "$work/tr-approval" 2>/dev/null; then
    echo "Commit succeeded without TPM transition" >&2
    exit 1
fi

# 2. Commit after a snapshot pin mutation (generation drift) must fail!
mkdir -p "$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11/snapshot"
printf '%s\n' "$new_img" >"$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11/omarchy-boot-image"
if OMAFAZE_TRANSITION_COMMITTED=1 bash "$proto" commit --receipt "$work/receipt.json" --approval-dir "$work/tr-approval" 2>/dev/null; then
    echo "Commit succeeded across snapshot generation drift" >&2
    exit 1
fi
rm -rf "$OMARCHY_BOOT_LIVE_ROOT/.snapshots/11"

# 3. Valid commit activates candidate default while retaining previous UKI until finalize.
OMAFAZE_TRANSITION_COMMITTED=1 bash "$proto" commit --receipt "$work/receipt.json" --approval-dir "$work/tr-approval"
grep -qx "default omarchy-01234567-$new_img.efi" "$OMARCHY_BOOT_ESP/loader/loader.conf"
grep -qx 'editor no' "$OMARCHY_BOOT_ESP/loader/loader.conf"
[[ -f "$OMARCHY_BOOT_ESP/EFI/Linux/omarchy-01234567-$old_img.efi" ]]
[[ -f "$OMARCHY_BOOT_ESP/EFI/Linux/omarchy-01234567-$new_img.efi" ]]

# 4. Finalize updates approval, drops superseded default, and classifies obsolete snapshot 10 as recovery-only.
OMAFAZE_FINALIZATION_COMMITTED=1 bash "$proto" finalize --receipt "$work/receipt.json" --final-approval-dir "$work/fn-approval"
[[ ! -e "$OMARCHY_BOOT_ESP/EFI/Linux/omarchy-01234567-$old_img.efi" ]]
python3 - "$OMARCHY_BOOT_STORE/snapshot-policy.json" "$old_img" <<'PY'
import json, pathlib, sys
pol = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert pol["auto_tpm_approved"] == []
assert pol["recovery_only"] == [{"number": 10, "image_id": sys.argv[2]}]
PY

# 5. Cancel cleans up staged artifact without touching loader.conf.
bash "$proto" stage --receipt "$work/receipt2.json"
bash "$proto" cancel --receipt "$work/receipt2.json"
grep -qx "default omarchy-01234567-$new_img.efi" "$OMARCHY_BOOT_ESP/loader/loader.conf"

echo "PASS: Omarchy staging prototype contract verified."
