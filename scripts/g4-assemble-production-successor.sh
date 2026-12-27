#!/usr/bin/env bash
# Read-only against the live issuer and ESP; publish a bundle only after validation.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1

die() { echo "Refusing production successor assembly: $*" >&2; exit 1; }
[[ $EUID == 0 && ${OMAFAZE_G4_ASSEMBLE_SUCCESSOR:-} == YES-ASSEMBLE-PRODUCTION-SUCCESSOR ]] ||
    die "requires root and the explicit assembly gate"
# Serialize with sync via O_NOFOLLOW + fstat/samestat/mode-0600 flock.
# Coordinator live validation at deployment is still mandatory; this lock
# does not authorize later use of the output bundle.
LOCK_FILE="/run/omafaze-omarchy-sync.lock"
if [[ ${1:-} == "--_g4_locked" ]]; then
    shift
    /usr/bin/python3 - "$LOCK_FILE" <<'PYVERIFY' || die "sync lock verification failed"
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
    proc = subprocess.run([bash_bin, script_path, "--_g4_locked", *args])
    rc = proc.returncode
    sys.exit(128 - rc if rc < 0 else rc)
finally:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
PYLOCK
fi
qualification=()
if [[ ${1:-} == --qualify-candidate ]]; then
    [[ $# == 8 && $2 =~ ^[a-f0-9]{64}$ && -n ${OMAFAZE_ARCHIVE_DIR:-} ]] ||
        die "qualification requires the approved record SHA-256 and OMAFAZE_ARCHIVE_DIR"
    qualification=(--qualify-candidate "$2" "$4")
    shift 2
fi
[[ $# == 6 ]] || die "usage: $0 [--qualify-candidate RECORD_SHA256] NEW_WORK_DIR PREDECESSOR_SHA256 LUKS_UUID DISK_SHA256 LOADER_CONF_SHA256 DB_CERT"
work=$1 predecessor=$2 uuid=$3 disk_sha=$4 loader_sha=$5 cert=$6
for digest in "$predecessor" "$disk_sha" "$loader_sha"; do
    [[ $digest =~ ^[a-f0-9]{64}$ ]] || die "expected lowercase SHA-256 pin"
done
[[ $uuid =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]] ||
    die "expected canonical LUKS UUID"
[[ $(cat /sys/class/dmi/id/sys_vendor) != QEMU ]] || die "QEMU is not a production target"
[[ $work == /var/lib/omafaze-g4-successor-* && ${work#/var/lib/} != */* && ! -L $work ]] ||
    die "use a new /var/lib/omafaze-g4-successor-* directory"
mkdir -- "$work"
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
state=/var/lib/omafaze-disk
issuer=$state/issuer
pending=$state/pending-candidate
enrollment=$state/enrollment
signer=$state/issuer-approval/signer.pem
ledger=$issuer/issuer-attempt.json

# Lock already acquired above via O_NOFOLLOW + fstat/samestat/mode-0600 flock.
collect() {
    env -i PATH="$PATH" OUT_DIR="$1" EXPECTED_CANDIDATE_MANIFEST_SHA256="$predecessor" \
        EXPECTED_LUKS_UUID="$uuid" bash "$scripts/g3-early-unlock-evidence.sh"
    jq -e '.phase == "idle" and .anchor_position == "idle" and .phase_consistent == true' \
        "$1/raw/rollout-status.json" >/dev/null
}
cp -- "$ledger" "$work/ledger.json"
collect "$work/before"
cp -- "$work/before/raw/handoff.json" "$work/handoff.json"
cp -- "$pending"/{candidate.efi,prospective-tuple.json,target-loader.efi} "$work/"
cp -- "$pending/generation-receipt.json" "$work/"
# Release archive and, for qualification only, installed payload must verify
# against the explicitly approved candidate record.
_repo_root="$(cd -- "$scripts/.." && pwd)"
# Provenance manifest resolution: explicit env > repo layout (dev) >
# packaged layout (/usr/share/omafaze-disk, shipped by the integration
# package).  Packaged installs have no dev checkout and no retained
# .pkg.tar.zst next to the scripts; the resolver then verifies the
# installed payload against the shipped manifest (see below).
_prov_manifest=""
for _cand in "${OMAFAZE_RELEASE_MANIFEST:-}" \
             "$_repo_root/packaging/arch/production/release-provenance.json" \
             /usr/share/omafaze-disk/release-provenance.json; do
    if [[ -n $_cand && -f $_cand ]]; then _prov_manifest="$_cand"; break; fi
done
[[ -n $_prov_manifest ]] || die "release provenance manifest not found (OMAFAZE_RELEASE_MANIFEST, repo packaging/arch/production, or /usr/share/omafaze-disk)"
_resolver_args=()
if ((${#qualification[@]})); then
    _resolver_args=(--qualification-admission "${qualification[1]}" --predecessor "$predecessor" \
        --archive-dir "$OMAFAZE_ARCHIVE_DIR")
else
    # Explicit OMAFAZE_ARCHIVE_DIR is always enforced when set.  In a
    # dev checkout, local package archives under packaging/arch/production
    # are also checked.  Packaged installs with ARCHIVE_DIR= empty (no
    # OMAFAZE_ARCHIVE_DIR, no dev checkout) verify the installed payload
    # against /usr/share/omafaze-disk/release-provenance.json only --
    # never guess a stale ~/.local/state/m6-candidate-* directory.
    [[ -z ${OMAFAZE_ARCHIVE_DIR:-} ]] || _resolver_args+=(--archive-dir "$OMAFAZE_ARCHIVE_DIR")
    _repo_pkg_dir="$_repo_root/packaging/arch/production"
    if [[ -d $_repo_pkg_dir ]] && compgen -G "$_repo_pkg_dir/*.pkg.tar.zst" >/dev/null; then
        _resolver_args+=(--archive-dir "$_repo_pkg_dir")
    fi
fi
check_release() {
    python3 "$scripts/resolve-release-pin.py" \
        --manifest "$_prov_manifest" \
        --env-pin "$disk_sha" \
        --actual-sha256 "$(sha256sum -- /usr/bin/omafaze-disk | awk '{print $1}')" \
        --verify-installed "${_resolver_args[@]}" "$@" >/dev/null
}
check_release \
    || die "qualified archive/provenance verification failed (set OMAFAZE_ARCHIVE_DIR to the verified archive location)"
# Pass only the supported inputs, without diagnostic or sandbox overrides.
env -i PATH="$PATH" OUT_DIR="$work/candidate-verification" CANDIDATE_DIR="$pending" \
    ENROLLMENT_BUNDLE="$enrollment" SIGNING_CERT="$cert" \
    EXPECTED_LUKS_UUID="$uuid" EXPECTED_DISK_SHA256="$disk_sha" \
    EXPECTED_EMBEDDED_DISK_SHA256="$disk_sha" EXPECTED_LOADER_CONF_SHA256="$loader_sha" \
    OMAFAZE_DISK_BIN=/usr/bin/omafaze-disk OMAFAZE_ARCHIVE_DIR="${OMAFAZE_ARCHIVE_DIR:-}" \
    bash "$scripts/g3-verify-candidate.sh" "${qualification[@]}"

cp -- "/boot/EFI/Linux/omafaze-$predecessor.efi" "$work/target-current.efi"
cp -- /sys/kernel/security/tpm0/binary_bios_measurements "$work/target-event-log.bin"
[[ ! -s $pending/target-credentials.bin ]] || cp -- "$pending/target-credentials.bin" "$work/"
cp -- "$state"/keys/{PK.esl,KEK.esl,db.esl} "$work/"
if [[ -f $state/keys/dbx.esl ]]; then cp -- "$state/keys/dbx.esl" "$work/"; fi
cp -- "$issuer/writer-public.bin" "$work/writer-signer.pub"
cp -- "$enrollment/signer.pub" "$work/approval-signer.pub"
python3 "$scripts/g2-approval-signer.py" verify --pem "$signer" --pub "$work/approval-signer.pub"
printf '{"schema_version":1,"profile":"insyde-systemd-stub-v1"}\n' >"$work/target-baseline.json"

python3 - "$work" "$issuer" "$predecessor" "$uuid" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

work, issuer = map(Path, sys.argv[1:3])
predecessor, uuid = sys.argv[3:5]

def require(condition, message):
    if not condition:
        sys.exit(f"Refusing production successor assembly: {message}")

def read_json(path):
    return json.loads(path.read_bytes())

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

ledger = read_json(work / "ledger.json")
enrollment = read_json(issuer / "issuer-enrollment.json")
authorities = enrollment["authorities"]
ref = hashlib.sha256(b"omafaze-disk/production/unseal-policy/v1").digest()
require(bytes(authorities["unseal_policy_ref"]) == ref, "wrong unseal policy domain")
require(ledger["state"] == "idle" and 2 <= ledger["generation"]
        and 2 + 2 * ledger["generation"] <= ledger["nv_debits"] <= 200,
        "issuer not consistently idle")
require(ledger["nv_debits"] + 4 <= 200, "insufficient NV budget for transition and completion")
handoff = read_json(work / "handoff.json")
require(handoff["unlock_anchor"] == ledger["anchor"], "handoff anchor differs from ledger")
boot_id = bytes.fromhex(Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", ""))
require(boot_id == bytes(handoff["boot_id"]), "stale predecessor handoff")
require(bytes(handoff["root"]["uuid"]).hex() == uuid.replace("-", ""), "wrong root binding")
require(type(authorities["header_bytes"]) is int and
        4096 <= authorities["header_bytes"] <= 64 * 1024 * 1024, "invalid header size")
with Path(f"/dev/disk/by-uuid/{uuid}").open("rb") as device:
    header = device.read(authorities["header_bytes"])
require(len(header) == authorities["header_bytes"] and
        hashlib.sha256(header).digest() == bytes(handoff["root"]["header_sha256"]),
        "live LUKS header differs from finalized root binding")
require(digest(work / "target-current.efi") == predecessor, "predecessor UKI hash changed")
manifest = digest(work / "candidate.efi")
receipt = read_json(work / "generation-receipt.json")
require(manifest == receipt["candidate_manifest_sha256"] ==
        read_json(work / "prospective-tuple.json")["artifacts_sha256"],
        "candidate receipt, bytes and prediction disagree")
require(receipt["previous_default_entry"] == f"omafaze-{predecessor}.efi",
        "candidate was not prepared against this predecessor default")
for kind in ("anchor", "witness"):
    index = f'0x{enrollment[kind]["index"]:08x}'
    public = subprocess.check_output(
        ["/usr/bin/tpm2_nvreadpublic", "-T", "device:/dev/tpmrm0", index], text=True,
    )
    name = re.search(r"^\s+name:\s*(000b[0-9a-f]{64})\s*$", public, re.M | re.I)
    require(name and bytes.fromhex(name[1])[2:] == bytes(ledger[kind]["name"]),
            f"live {kind} Name differs from ledger")
    if kind == "anchor":
        (work / "anchor-name").write_text(name[1])
        (work / "anchor-index").write_text(index)
        (work / "anchor-policy").write_text(bytes(enrollment[kind]["authorization_policy"]).hex())
anchor = bytes(ledger["anchor"]["value"])
(work / "live-anchor.bin").write_bytes(anchor)
(work / "boot-id.bin").write_bytes(boot_id)
(work / "prod-template.json").write_text(json.dumps({"authorities": authorities}))
context = {
    "anchor_hex": anchor.hex(), "anchor_name_hex": (work / "anchor-name").read_text(),
    "previous_tuple_values": handoff["unlock_tuple"]["values"], "artifacts_sha256": predecessor,
    "root": handoff["root"], "header_bytes": authorities["header_bytes"], "unseal_ref_hex": ref.hex(),
}
(work / "predecessor-context.json").write_text(json.dumps(context))
PY

anchor=$(od -An -tx1 -v "$work/live-anchor.bin" | tr -d ' \n')
approval="/boot/approval/$anchor.bundle"
cp -- "$approval" "$work/predecessor.bundle"
python3 "$scripts/verify-predecessor-envelope.py" "$work/predecessor.bundle" - \
    "$work/predecessor-context.json" "$signer" "$scripts"

# Require a content-addressed Type #2 recovery image for new physical successors.
objcopy --dump-section ".cmdline=$work/candidate.cmdline" "$work/candidate.efi" "$work/.pe-copy"
fallback=$(python3 - "$work/candidate.cmdline" <<'PY'
import re
import sys
from pathlib import Path

tokens = Path(sys.argv[1]).read_bytes().rstrip(b"\0").decode().split()
entries = [token.split("=", 1)[1] for token in tokens if token.startswith("omafaze.fallback=")]
if len(entries) != 1 or not re.fullmatch(r"omafaze-recovery-[a-f0-9]{64}\.efi", entries[0]):
    sys.exit("Refusing production successor without a content-addressed Type #2 recovery UKI")
print(entries[0])
PY
)
recovery=/boot/EFI/Linux/$fallback
recovery_sha=${fallback#omafaze-recovery-}
[[ $(sha256sum -- "$recovery" | cut -d' ' -f1) == "${recovery_sha%.efi}" ]] ||
    die "recovery image hash differs from the signed fallback selector"
sbverify --cert "$cert" "$recovery"
if ((${#qualification[@]})); then
    check_release --recovery "${recovery_sha%.efi}" ||
        die "qualification candidate or recovery identity changed"
fi

python3 "$scripts/native-production-bundle.py" rollout --work-dir "$work" \
    --bundle-dir "$work/.bundle-building" --anchor-name "$(<"$work/anchor-name")" \
    --anchor-index "$(<"$work/anchor-index")" --nv-auth-policy "$(<"$work/anchor-policy")" \
    --signer-pem "$signer"
env -i PATH="$PATH" omafaze-coordinator validate-bundle --bundle-dir "$work/.bundle-building" --live-check
collect "$work/after"
cmp "$work/handoff.json" "$work/after/raw/handoff.json"
cmp "$ledger" "$work/ledger.json"
cmp "$approval" "$work/predecessor.bundle"
cmp "$pending/candidate.efi" "$work/candidate.efi"
[[ $(sha256sum /boot/loader/loader.conf | cut -d' ' -f1) == "$loader_sha" ]] ||
    die "loader configuration changed"
if ((${#qualification[@]})); then
    printf '%s\n' "${qualification[1]}" >"$work/qualification-record.sha256"
fi
sync -f "$work/.bundle-building"
mv -T -- "$work/.bundle-building" "$work/bundle"
sync -f "$work"
echo "G4_PRODUCTION_SUCCESSOR_ASSEMBLED bundle=$work/bundle"
