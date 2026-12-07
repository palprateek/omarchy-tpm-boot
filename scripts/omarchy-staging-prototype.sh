#!/usr/bin/env bash
# Prototype Omarchy Secure Boot UKI staging/commit contract (docs/DECISIONS.md).
# Isolated test-mode prototype only; refuses to operate on host paths.
set -euo pipefail
umask 077

if [[ "${OMARCHY_BOOT_TEST:-}" != "1" ]]; then
    echo "Refusing to run staging prototype outside OMARCHY_BOOT_TEST=1" >&2
    exit 1
fi

: "${OMARCHY_BOOT_STORE:?}"
: "${OMARCHY_BOOT_ESP:?}"
: "${OMARCHY_BOOT_XBOOTLDR:?}"
: "${OMARCHY_BOOT_LOCK:?}"
: "${OMAFAZE_OUTER_LOCK:?}"
: "${OMARCHY_BOOT_LIVE_ROOT:?}"
: "${OMARCHY_BOOT_MACHINE_ID:?}"
: "${OMARCHY_BOOT_SIGNED_LOADER:?}"

for forbidden in /var/lib/omarchy/boot /boot /efi /run/omarchy-boot.lock /run/omafaze-disk; do
    for candidate in "$OMARCHY_BOOT_STORE" "$OMARCHY_BOOT_ESP" "$OMARCHY_BOOT_XBOOTLDR" "$OMARCHY_BOOT_LOCK" "$OMAFAZE_OUTER_LOCK"; do
        if [[ "$candidate" == "$forbidden" || "$candidate" == "$forbidden"/* ]]; then
            echo "Refusing host path $candidate in prototype" >&2
            exit 1
        fi
    done
done

STORE=$OMARCHY_BOOT_STORE
ESP=$OMARCHY_BOOT_ESP
BOOT=$OMARCHY_BOOT_XBOOTLDR

acquire_ordered_locks() {
    mkdir -p "$(dirname "$OMAFAZE_OUTER_LOCK")" "$(dirname "$OMARCHY_BOOT_LOCK")"
    exec 8>"$OMAFAZE_OUTER_LOCK"
    flock -w 10 8
    exec 9>"$OMARCHY_BOOT_LOCK"
    flock -w 10 9
}

kv_get() {
    local file=$1 key=$2
    [[ -f $file ]] || return 0
    sed -n "s/^$key=//p" "$file" | tail -1
}

namespace() {
    local id
    id=$(<"$OMARCHY_BOOT_MACHINE_ID")
    echo "${id:0:8}"
}

loader_default_file() {
    local conf=$ESP/loader/loader.conf def
    [[ -r $conf ]] || return 0
    def=$(sed -nE 's/^default[[:space:]]+([^[:space:]]+).*/\1/p' "$conf" | tail -1)
    echo "${def%%@*}"
}

compute_generation_json() {
    local pkgbase preferred_link image_dir kver image_id cmdline_sha prev_image uki_inputs_sha
    pkgbase=$(kv_get "$STORE/state" preferred)
    if [[ -z $pkgbase ]]; then
        pkgbase=$(basename "$(find "$STORE/current" -maxdepth 1 -type l | sort | head -n 1)")
    fi
    preferred_link=$STORE/current/$pkgbase
    [[ -L $preferred_link ]] || { echo "Missing current image for $pkgbase" >&2; return 1; }
    image_id=$(basename "$(readlink "$preferred_link")")
    image_dir=$STORE/images/$image_id
    kver=$(kv_get "$image_dir/manifest" KVER)
    cmdline_sha=$(kv_get "$image_dir/manifest" CMDLINE | sha256sum | awk '{print $1}')
    prev_image=""
    if [[ -L $STORE/previous/$pkgbase ]]; then
        prev_image=$(basename "$(readlink "$STORE/previous/$pkgbase")")
    fi
    uki_inputs_sha=$(
        {
            [[ -f ${OMARCHY_BOOT_UKI_CONFIG:-/dev/null} ]] && cat "${OMARCHY_BOOT_UKI_CONFIG}"
            cat "$image_dir/manifest"
        } | sha256sum | awk '{print $1}'
    )

    python3 - "$pkgbase" "$kver" "$image_id" "$cmdline_sha" "$prev_image" "$uki_inputs_sha" \
        "$STORE" "$OMARCHY_BOOT_LIVE_ROOT" <<'PY'
import json, pathlib, sys

pkgbase, kver, image_id, cmdline_sha, prev_image, uki_inputs_sha, store_dir, live_root = sys.argv[1:]
store = pathlib.Path(store_dir)
snaps_dir = pathlib.Path(live_root) / ".snapshots"
pinned = []
if snaps_dir.is_dir():
    for d in sorted(snaps_dir.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else -1):
        pin = d / "omarchy-boot-image"
        if d.name.isdigit() and pin.is_file() and (d / "snapshot").is_dir():
            pinned.append({"number": int(d.name), "image_id": pin.read_text().strip()})

journal = store / "restore" / "journal"
restore_state = None
if journal.is_file():
    for line in journal.read_text().splitlines():
        if line.startswith("STATE="):
            restore_state = line.split("=", 1)[1].strip()
backup_image = None
state_file = store / "state"
if state_file.is_file():
    for line in state_file.read_text().splitlines():
        if line.startswith("backup_image="):
            val = line.split("=", 1)[1].strip()
            backup_image = val or None

print(json.dumps({
    "package": {
        "pkgbase": pkgbase,
        "kver": kver,
        "image_id": image_id,
        "cmdline_sha256": list(bytes.fromhex(cmdline_sha)),
        "previous_image": prev_image or None,
        "uki_inputs_sha256": list(bytes.fromhex(uki_inputs_sha)),
    },
    "snapshot": {
        "pinned_snapshots": pinned,
        "restore_state": restore_state,
        "backup_image": backup_image,
    },
}))
PY
}

publish_atomic() {
    local src=$1 dst=$2 dir tmp
    dir=$(dirname "$dst")
    mkdir -p "$dir"
    tmp="$dir/.$(basename "$dst").tmp.$$"
    cp "$src" "$tmp"
    chmod 0600 "$tmp"
    sync "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$dst"
    sync "$dir" 2>/dev/null || true
}

cmd_stage() {
    local receipt_out=""
    while (($#)); do
        case $1 in
            --receipt) receipt_out=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -n $receipt_out ]] || { echo "Missing --receipt" >&2; exit 2; }
    acquire_ordered_locks

    local gen_json image_id image_dir kver cmdline ns entry_id stage_id stage_dir out_uki
    gen_json=$(compute_generation_json)
    image_id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["package"]["image_id"])' "$gen_json")
    kver=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["package"]["kver"])' "$gen_json")
    image_dir=$STORE/images/$image_id
    cmdline=$(kv_get "$image_dir/manifest" CMDLINE)
    ns=$(namespace)
    entry_id="omarchy-$ns-$image_id.efi"
    stage_id=$(openssl rand -hex 16)
    stage_dir=$STORE/staged/$stage_id
    mkdir -p "$stage_dir"
    out_uki=$stage_dir/candidate.efi

    : >"$stage_dir/empty.conf"
    printf 'ID=omarchy\nTITLE=Omarchy\n' >"$stage_dir/profile"
    printf 'NAME="Omarchy"\nID=omarchy\nIMAGE_ID=omarchy\nPRETTY_NAME="Omarchy"\nIMAGE_VERSION=%s\n' "$kver" >"$stage_dir/osrel"
    printf '%s' "$cmdline" >"$stage_dir/cmdline"
    local key=$STORE/keys/db.key cert=$STORE/keys/db.crt
    [[ -f $key && -f $cert ]] || { echo "Missing signing key/cert in $STORE/keys" >&2; exit 1; }
    ukify build --config="${OMARCHY_BOOT_UKI_CONFIG:-$stage_dir/empty.conf}" \
        --linux="$image_dir/vmlinuz" --initrd="$image_dir/initramfs.img" --uname="$kver" \
        --profile="@$stage_dir/profile" --os-release="@$stage_dir/osrel" \
        --cmdline="@$stage_dir/cmdline" \
        --signtool=sbsign --no-sign-kernel \
        --secureboot-private-key="$key" --secureboot-certificate="$cert" \
        --output="$out_uki" >/dev/null
    sbverify --cert "$cert" "$out_uki" >/dev/null

    local prev_entry
    prev_entry=$(loader_default_file)
    python3 - "$receipt_out" "$stage_id" "$entry_id" "$out_uki" "$OMARCHY_BOOT_SIGNED_LOADER" "$gen_json" "$prev_entry" <<'PY'
import hashlib, json, pathlib, sys

out_path, stage_id, entry_id, uki_path, loader_path, gen_json, prev_entry = sys.argv[1:]
uki_bytes = pathlib.Path(uki_path).read_bytes()
loader_bytes = pathlib.Path(loader_path).read_bytes()
receipt = {
    "schema_version": 1,
    "stage_id": stage_id,
    "entry_id": entry_id,
    "profile_id": "omarchy",
    "uki_path": uki_path,
    "uki_sha256": list(hashlib.sha256(uki_bytes).digest()),
    "uki_size": len(uki_bytes),
    "loader_path": loader_path,
    "loader_sha256": list(hashlib.sha256(loader_bytes).digest()),
    "generation": json.loads(gen_json),
    "previous_entry_id": prev_entry or None,
}
pathlib.Path(out_path).write_text(json.dumps(receipt, indent=2))
PY
    echo "STAGED:$stage_id:$entry_id"
}

cmd_commit() {
    local receipt_path="" approval_dir=""
    while (($#)); do
        case $1 in
            --receipt) receipt_path=${2:?}; shift 2 ;;
            --approval-dir) approval_dir=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -f $receipt_path && -d $approval_dir ]] || { echo "Missing --receipt or --approval-dir" >&2; exit 2; }
    acquire_ordered_locks

    [[ "${OMAFAZE_TRANSITION_COMMITTED:-0}" == "1" ]] || {
        echo "Refusing to commit before TPM transition anchor is committed" >&2
        exit 1
    }

    local live_gen
    live_gen=$(compute_generation_json)
    python3 - "$receipt_path" "$live_gen" "$approval_dir/approval.json" <<'PY'
import hashlib, json, pathlib, sys

receipt = json.loads(pathlib.Path(sys.argv[1]).read_text())
live_gen = json.loads(sys.argv[2])
approval = json.loads(pathlib.Path(sys.argv[3]).read_text())
uki = pathlib.Path(receipt["uki_path"]).read_bytes()

assert receipt["schema_version"] == 1
assert receipt["generation"] == live_gen, "Generation changed since candidate staging"
assert len(uki) == receipt["uki_size"], "Staged UKI size changed"
assert list(hashlib.sha256(uki).digest()) == receipt["uki_sha256"], "Staged UKI digest changed"
assert approval["artifacts_sha256"] == receipt["uki_sha256"], "Approval does not bind staged UKI"
assert approval["old"] is not None, "Commit requires transition approval preserving previous boot"
PY

    local uki_path entry_id pkgbase prev_img
    uki_path=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uki_path"])' "$receipt_path")
    entry_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["entry_id"])' "$receipt_path")
    pkgbase=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["pkgbase"])' "$receipt_path")
    prev_img=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["previous_image"] or "")' "$receipt_path")

    publish_atomic "$uki_path" "$BOOT/EFI/Linux/$entry_id"
    for f in approval.json metadata.sig policy.sig; do
        publish_atomic "$approval_dir/$f" "$BOOT/approval/$f"
    done
    if [[ -n $prev_img && -d $STORE/images/$prev_img ]]; then
        mkdir -p "$STORE/previous"
        ln -sfn "../images/$prev_img" "$STORE/previous/.$pkgbase.new"
        mv -T "$STORE/previous/.$pkgbase.new" "$STORE/previous/$pkgbase"
    fi

    local conf="$ESP/loader/loader.conf" tmp
    mkdir -p "$(dirname "$conf")"
    tmp=$(mktemp "$conf.XXXXXX")
    { grep -vE '^(default|editor) ' "$conf" 2>/dev/null || true; echo "editor no"; echo "default $entry_id"; } >"$tmp"
    sync "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$conf"
    sync "$(dirname "$conf")" 2>/dev/null || true
    echo "COMMITTED:$entry_id"
}

cmd_finalize() {
    local receipt_path="" final_approval_dir=""
    while (($#)); do
        case $1 in
            --receipt) receipt_path=${2:?}; shift 2 ;;
            --final-approval-dir) final_approval_dir=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -f $receipt_path && -d $final_approval_dir ]] || { echo "Missing --receipt or --final-approval-dir" >&2; exit 2; }
    acquire_ordered_locks

    [[ "${OMAFAZE_FINALIZATION_COMMITTED:-0}" == "1" ]] || {
        echo "Refusing to finalize before TPM finalization anchor is committed" >&2
        exit 1
    }

    local prev_entry current_image
    prev_entry=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["previous_entry_id"] or "")' "$receipt_path")
    current_image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["image_id"])' "$receipt_path")

    for f in approval.json metadata.sig policy.sig; do
        publish_atomic "$final_approval_dir/$f" "$BOOT/approval/$f"
    done
    if [[ -n $prev_entry && $prev_entry != "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["entry_id"])' "$receipt_path")" ]]; then
        rm -f "$BOOT/EFI/Linux/$prev_entry"
    fi

    # Record obsolete snapshot images as recovery-only (never reapproved for automatic TPM unlock).
    python3 - "$STORE" "$OMARCHY_BOOT_LIVE_ROOT" "$current_image" <<'PY'
import json, pathlib, sys
store, live_root, current_image = sys.argv[1:]
snaps_dir = pathlib.Path(live_root) / ".snapshots"
auto = []
recovery_only = []
if snaps_dir.is_dir():
    for d in sorted(snaps_dir.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else -1):
        pin = d / "omarchy-boot-image"
        if d.name.isdigit() and pin.is_file():
            img = pin.read_text().strip()
            entry = {"number": int(d.name), "image_id": img}
            if img == current_image:
                auto.append(entry)
            else:
                recovery_only.append(entry)
(pathlib.Path(store) / "snapshot-policy.json").write_text(json.dumps({
    "auto_tpm_approved": auto,
    "recovery_only": recovery_only,
}, indent=2))
PY
    echo "FINALIZED"
}

cmd_cancel() {
    local receipt_path=""
    while (($#)); do
        case $1 in
            --receipt) receipt_path=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -f $receipt_path ]] || { echo "Missing --receipt" >&2; exit 2; }
    acquire_ordered_locks
    local stage_id
    stage_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["stage_id"])' "$receipt_path")
    rm -rf "${STORE:?}/staged/${stage_id:?}"
    echo "CANCELLED:$stage_id"
}

case ${1:-} in
    stage) shift; cmd_stage "$@" ;;
    commit) shift; cmd_commit "$@" ;;
    finalize) shift; cmd_finalize "$@" ;;
    cancel) shift; cmd_cancel "$@" ;;
    *) echo "Usage: $0 stage|commit|finalize|cancel ..." >&2; exit 2 ;;
esac
