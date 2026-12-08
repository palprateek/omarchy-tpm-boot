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

for forbidden in /var/lib/omarchy /boot /efi /run/omarchy-boot.lock /run/omafaze-disk /etc /usr; do
    for candidate in "$OMARCHY_BOOT_STORE" "$OMARCHY_BOOT_ESP" "$OMARCHY_BOOT_XBOOTLDR" "$OMARCHY_BOOT_LOCK" "$OMAFAZE_OUTER_LOCK" "$OMARCHY_BOOT_LIVE_ROOT" "$OMARCHY_BOOT_MACHINE_ID"; do
        resolved=$(realpath -m -- "$candidate")
        if [[ "$resolved" == "/" || "$candidate" == "/" || "$resolved" == "$forbidden" || "$resolved" == "$forbidden"/* || "$candidate" == "$forbidden" || "$candidate" == "$forbidden"/* ]]; then
            echo "Refusing host or root path $candidate ($resolved) in prototype" >&2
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
    tmp=$(mktemp "$dir/.$(basename "$dst").tmp.XXXXXX")
    cp "$src" "$tmp"
    chmod 0600 "$tmp"
    sync "$tmp"
    mv -f "$tmp" "$dst"
    sync "$dir"
}

publish_immutable() {
    local src=$1 dst=$2 dir tmp
    dir=$(dirname "$dst")
    mkdir -p "$dir"
    tmp=$(mktemp "$dir/.$(basename "$dst").tmp.XXXXXX")
    cp "$src" "$tmp"
    chmod 0600 "$tmp"
    sync "$tmp"
    if [[ -e $dst ]]; then
        if cmp -s "$tmp" "$dst"; then
            rm -f "$tmp"
            return 0
        fi
        rm -f "$tmp"
        echo "Refusing to overwrite distinct immutable boot artifact $dst" >&2
        return 1
    fi
    ln "$tmp" "$dst"
    rm -f "$tmp"
    sync "$dir"
}

validate_safe_id() {
    local val=$1 kind=$2
    if [[ ! $val =~ ^[A-Za-z0-9._-]+$ || $val == "." || $val == ".." ]]; then
        echo "Refusing unsafe $kind identifier: $val" >&2
        exit 1
    fi
}

validate_safe_efi() {
    local val=$1 kind=$2
    validate_safe_id "$val" "$kind"
    if [[ $val != *.efi || $val == ".efi" ]]; then
        echo "Refusing invalid EFI filename for $kind: $val" >&2
        exit 1
    fi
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

    local gen_json image_id image_dir kver cmdline entry_id stage_id stage_dir out_uki uki_hex
    gen_json=$(compute_generation_json)
    image_id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["package"]["image_id"])' "$gen_json")
    kver=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["package"]["kver"])' "$gen_json")
    image_dir=$STORE/images/$image_id
    cmdline=$(kv_get "$image_dir/manifest" CMDLINE)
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
    uki_hex=$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$out_uki")
    entry_id="omafaze-${uki_hex}.efi"
    validate_safe_efi "$entry_id" "entry_id"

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

verify_bundle_and_status() {
    python3 - "$@" <<'PY'
import base64, hashlib, json, os, pathlib, re, subprocess, sys

mode, receipt_path, bundle_path, status_path = sys.argv[1:5]
live_gen_json = sys.argv[5] if len(sys.argv) > 5 else None

receipt = json.loads(pathlib.Path(receipt_path).read_text())
status = json.loads(pathlib.Path(status_path).read_text())
bundle_file = pathlib.Path(bundle_path)
m = re.fullmatch(r"([0-9a-f]{64})\.bundle", bundle_file.name)
assert m, f"Bundle filename must be <64-hex>.bundle, got {bundle_file.name}"
anchor_hex = m.group(1)

stage_id = receipt.get("stage_id", "")
assert re.fullmatch(r"[0-9a-f]{32}", stage_id), f"Invalid stage_id {stage_id!r}"
store_root = pathlib.Path(os.environ["OMARCHY_BOOT_STORE"]).resolve()
stage_dir = (store_root / "staged" / stage_id).resolve()
raw_uki_path = pathlib.Path(receipt["uki_path"])
assert not raw_uki_path.is_symlink() and raw_uki_path.is_file(), "Staged UKI must be a regular file"
uki_resolved = raw_uki_path.resolve()
assert uki_resolved.is_relative_to(stage_dir), "Staged UKI escapes staged transaction directory"
loader_path = pathlib.Path(receipt["loader_path"])
assert not loader_path.is_symlink() and loader_path.is_file(), "Target loader must be a regular file"

assert status.get("phase_consistent") is True, "Rollout phase is inconsistent with TPM anchor"
if mode == "transition":
    assert status.get("anchor_position") == "transition", "TPM transition anchor not committed"
elif mode == "final":
    assert status.get("anchor_position") == "final", "TPM finalization anchor not committed"
    assert status.get("handoff_consistent") is True, "Boot handoff inconsistent for finalization"
else:
    raise AssertionError(f"Unknown mode {mode}")

raw_bundle = bundle_file.read_bytes()
assert len(raw_bundle) <= 32 * 1024, "SignedApprovalBundle exceeds limit"
envelope = json.loads(raw_bundle)
assert envelope.get("schema_version") == 1, "Unsupported SignedApprovalBundle schema_version"
approval_raw = base64.b64decode(envelope["approval_json_b64"], validate=True)
meta_sig = base64.b64decode(envelope["metadata_sig_b64"], validate=True)
pol_sig = base64.b64decode(envelope["policy_sig_b64"], validate=True)
assert 0 < len(meta_sig) <= 4096 and 0 < len(pol_sig) <= 4096, "Invalid bundle signature length"
assert len(approval_raw) <= 16 * 1024, "Approval JSON exceeds limit"
approval = json.loads(approval_raw)

assert approval.get("schema_version") == 1, "Unsupported Approval schema_version"
assert bytes(approval["anchor"]).hex() == anchor_hex, "Bundle filename does not match approval anchor"
assert receipt.get("schema_version") == 1
expected_entry = f"omafaze-{bytes(receipt['uki_sha256']).hex()}.efi"
assert receipt.get("entry_id") == expected_entry, f"Expected unified owner entry {expected_entry}"
assert approval["artifacts_sha256"] == receipt["uki_sha256"], "Approval does not bind staged UKI"
assert len(approval["root"]["uuid"]) == 16 and any(approval["root"]["uuid"]), "Invalid root UUID"
assert 4096 <= approval["header_bytes"] <= 64 * 1024 * 1024, "Invalid LUKS header_bytes"

if mode == "transition":
    assert live_gen_json is not None
    live_gen = json.loads(live_gen_json)
    uki = raw_uki_path.read_bytes()
    assert receipt["generation"] == live_gen, "Generation changed since candidate staging"
    assert len(uki) == receipt["uki_size"], "Staged UKI size changed"
    assert list(hashlib.sha256(uki).digest()) == receipt["uki_sha256"], "Staged UKI digest changed"
    cert = store_root / "keys" / "db.crt"
    subprocess.run(["sbverify", "--cert", str(cert), str(raw_uki_path)], check=True, stdout=subprocess.DEVNULL)
    helper = os.environ.get("OMAFAZE_HELPER")
    db_esl = os.environ.get("OMARCHY_BOOT_DB_ESL")
    auth_esl = os.environ.get("OMARCHY_BOOT_AUTHORITY_ESL", db_esl)
    if helper and db_esl:
        prosp = json.loads(subprocess.check_output([
            helper,
            "prospective-tuple",
            "--uki", str(raw_uki_path),
            "--loader", str(loader_path),
            "--pk-esl", os.environ.get("OMARCHY_BOOT_PK_ESL", db_esl),
            "--kek-esl", os.environ.get("OMARCHY_BOOT_KEK_ESL", db_esl),
            "--db-esl", db_esl,
            "--authority-esl", auth_esl,
        ]))
        assert approval["candidate"] == prosp["tuple"], "Approval candidate tuple does not match verified prospective UKI measurement"
    assert approval["old"] is not None and approval["old"] != approval["candidate"], (
        "Commit requires distinct transition previous boot until finalization"
    )
else:
    assert approval["old"] is None, "Finalize requires finalization approval with old == null"
print(anchor_hex)
PY
}

cmd_commit() {
    local receipt_path="" bundle_path="" status_path=""
    while (($#)); do
        case $1 in
            --receipt) receipt_path=${2:?}; shift 2 ;;
            --bundle) bundle_path=${2:?}; shift 2 ;;
            --rollout-status) status_path=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -f $receipt_path && -f $bundle_path && -f $status_path ]] || {
        echo "Missing --receipt, --bundle, or --rollout-status" >&2
        exit 2
    }
    acquire_ordered_locks

    local live_gen anchor_hex
    live_gen=$(compute_generation_json)
    anchor_hex=$(verify_bundle_and_status transition "$receipt_path" "$bundle_path" "$status_path" "$live_gen")

    local uki_path entry_id pkgbase prev_img
    uki_path=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uki_path"])' "$receipt_path")
    entry_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["entry_id"])' "$receipt_path")
    pkgbase=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["pkgbase"])' "$receipt_path")
    prev_img=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["previous_image"] or "")' "$receipt_path")
    validate_safe_efi "$entry_id" "entry_id"
    validate_safe_id "$pkgbase" "pkgbase"
    if [[ -n $prev_img ]]; then
        validate_safe_id "$prev_img" "previous_image"
    fi

    publish_immutable "$bundle_path" "$BOOT/approval/${anchor_hex}.bundle"
    publish_immutable "$uki_path" "$BOOT/EFI/Linux/$entry_id"
    if [[ -n $prev_img && -d $STORE/images/$prev_img ]]; then
        mkdir -p "$STORE/previous"
        ln -sfn "../images/$prev_img" "$STORE/previous/.$pkgbase.new"
        mv -T "$STORE/previous/.$pkgbase.new" "$STORE/previous/$pkgbase"
    fi

    local conf="$ESP/loader/loader.conf" tmp
    mkdir -p "$(dirname "$conf")"
    tmp=$(mktemp "$conf.XXXXXX")
    { grep -vE '^(default|editor) ' "$conf" 2>/dev/null || true; echo "editor no"; echo "default $entry_id"; } >"$tmp"
    sync "$tmp"
    mv -f "$tmp" "$conf"
    sync "$(dirname "$conf")"
    echo "COMMITTED:$entry_id"
}

cmd_finalize() {
    local receipt_path="" bundle_path="" status_path=""
    while (($#)); do
        case $1 in
            --receipt) receipt_path=${2:?}; shift 2 ;;
            --bundle) bundle_path=${2:?}; shift 2 ;;
            --rollout-status) status_path=${2:?}; shift 2 ;;
            *) echo "Unknown arg: $1" >&2; exit 2 ;;
        esac
    done
    [[ -f $receipt_path && -f $bundle_path && -f $status_path ]] || {
        echo "Missing --receipt, --bundle, or --rollout-status" >&2
        exit 2
    }
    acquire_ordered_locks

    local anchor_hex
    anchor_hex=$(verify_bundle_and_status final "$receipt_path" "$bundle_path" "$status_path")

    local prev_entry current_image current_entry
    prev_entry=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["previous_entry_id"] or "")' "$receipt_path")
    current_entry=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["entry_id"])' "$receipt_path")
    current_image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"]["package"]["image_id"])' "$receipt_path")
    validate_safe_efi "$current_entry" "entry_id"
    validate_safe_id "$current_image" "image_id"

    publish_immutable "$bundle_path" "$BOOT/approval/${anchor_hex}.bundle"
    if [[ -n $prev_entry ]]; then
        validate_safe_efi "$prev_entry" "previous_entry_id"
        if [[ $prev_entry != "$current_entry" ]]; then
            rm -f "$BOOT/EFI/Linux/$prev_entry"
        fi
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
    if [[ ! $stage_id =~ ^[0-9a-f]{32}$ ]]; then
        echo "Refusing invalid stage_id: $stage_id" >&2
        exit 1
    fi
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
