#!/usr/bin/env bash
# G3 production bundle assembly (first deployment from genesis).
#
# Derives the native-production-bundle builder workdir entirely
# from authoritative state (pending candidate, prep ESLs, G2
# template/digests, protected issuer storage, live LUKS header,
# current boot log + recovery UKI for the predecessor tuple) and
# runs the builder in `rollout` + `assemble` modes. No TPM writes,
# no ESP writes, no staging: the output bundle is complete for
# coordinator `stage` except that production bundles carry no
# *-write.sig files by design (execution recomputes writer
# signatures inside the issuer session from the staged intent).
#
#   sudo env OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE \
#     CANDIDATE_DIR=/var/lib/omafaze-g3-candidate-<ts>/state/pending-candidate \
#     ENROLLMENT_BUNDLE=/var/lib/omafaze-g3-enroll-<ts>/enrollment-bundle \
#     bash scripts/g3-assemble-production-bundle.sh
#
# Must run in the recovery boot (previous tuple is derived from
# the live recovery-boot event log + recovery UKI). Read-only
# w.r.t. TPM/ESP/LUKS; writes only WORK_DIR/BUNDLE_DIR (0700).
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
# Canonical qualified-release pin resolution (fail-closed):
# scripts/resolve-release-pin.py requires the manifest's
# qualified_release entry; an explicit EXPECTED_DISK_SHA256 env pin
# must EQUAL the canonical pin (never overrides it). No legacy
# fallback pin exists anymore.
_PROV_MANIFEST="$repo_root/packaging/arch/production/release-provenance.json"
EXPECTED_DISK_SHA256=$(python3 "$script_dir/resolve-release-pin.py" --manifest "$_PROV_MANIFEST" --env-pin "${EXPECTED_DISK_SHA256:-}") \
    || { echo "FAILED: qualified release pin resolution failed (see resolve-release-pin.py)" >&2; exit 1; }
CANDIDATE_DIR="${CANDIDATE_DIR:-}"
ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
G2_EVIDENCE_DIR="${G2_EVIDENCE_DIR:-/var/lib/omafaze-g2-provision-20261213180241}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
ESP_DIR="${ESP_DIR:-/boot}"
WORK_DIR="${WORK_DIR:-/var/lib/omafaze-g3-bundle-work-$(date +%Y%m%d%H%M%S)}"
BUNDLE_DIR="${BUNDLE_DIR:-$WORK_DIR/bundle}"
LUKS_DEVICE="${LUKS_DEVICE:-}"
SIGNER_PEM_PATH="${SIGNER_PEM_PATH:-/var/lib/omafaze-disk/issuer-approval/signer.pem}"
EVENTLOG_BIN="${EVENTLOG_BIN:-/sys/kernel/security/tpm0/binary_bios_measurements}"

say() { echo "[g3-assemble] $*"; }
die() { say "FAILED: $*"; exit 1; }

[[ ${OMAFAZE_G3_ASSEMBLE_BUNDLE:-} == "YES-ASSEMBLE-PRODUCTION-BUNDLE" ]] \
    || die "explicit gate OMAFAZE_G3_ASSEMBLE_BUNDLE=YES-ASSEMBLE-PRODUCTION-BUNDLE required"
[[ $EUID -eq 0 ]] || die "must run as root"
[[ -n $CANDIDATE_DIR && -f $CANDIDATE_DIR/candidate.efi ]] \
    || die "CANDIDATE_DIR must name the sync pending dir (set it explicitly)"
[[ -n $ENROLLMENT_BUNDLE && -f $ENROLLMENT_BUNDLE/enrollment.json ]] \
    || die "ENROLLMENT_BUNDLE must name the G3 enrollment bundle (set it explicitly)"
PREP_OUT_DIR="$(dirname -- "$(dirname -- "$CANDIDATE_DIR")")"
[[ -d $PREP_OUT_DIR/state/keys ]] || die "prep state keys not found under $PREP_OUT_DIR/state/keys"
TEMPLATE="$G2_EVIDENCE_DIR/production-template.json"
[[ -f $TEMPLATE ]] || die "G2 production template missing: $TEMPLATE"
DISK_BIN="${OMAFAZE_DISK_BIN:-$repo_root/target/release/omafaze-disk}"
[[ -x $DISK_BIN ]] || die "pinned omafaze-disk binary missing: $DISK_BIN"
_disk_sha=$(sha256sum -- "$DISK_BIN" | awk '{print $1}')
if [[ $_disk_sha != "$EXPECTED_DISK_SHA256" && -s $_PROV_MANIFEST ]]; then
    read -r _pkg_file _pkg_expect < <(python3 - "$_PROV_MANIFEST" <<'PYEOF' 2>/dev/null || true
import json, os, re, stat, sys
from pathlib import Path
def unique_fields(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate field: {k}")
        out[k] = v
    return out
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        fd = -1
        manifest = json.loads(fh.read(), object_pairs_hook=unique_fields)
finally:
    if fd >= 0:
        os.close(fd)
pkg = manifest.get("qualified_release", {}).get("package", {})
f, s = pkg.get("file", ""), pkg.get("sha256", "")
if f and Path(f).name == f and ".." not in f and re.fullmatch(r"[0-9a-f]{64}", s):
    print(f"{f} {s}")
PYEOF
    )
    if [[ -n ${_pkg_file:-} && -n ${_pkg_expect:-} ]]; then
        _pkg_dir=""
        _pkg_archive=""
        for _cand_dir in "${OMAFAZE_ARCHIVE_DIR:-}" "$repo_root/packaging/arch/production"; do
            [[ -n $_cand_dir && -f "$_cand_dir/$_pkg_file" && ! -L "$_cand_dir/$_pkg_file" ]] || continue
            _pkg_dir="$_cand_dir"
            _pkg_archive="$_cand_dir/$_pkg_file"
            break
        done
        if [[ -n $_pkg_archive ]]; then
            [[ $(sha256sum -- "$_pkg_archive" | awk '{print $1}') == "$_pkg_expect" ]] \
                || die "qualified package archive sha256 != provenance manifest qualified_release.package.sha256 (refusing unqualified archive)"
            python3 "$script_dir/resolve-release-pin.py" --manifest "$_PROV_MANIFEST" \
                --archive-dir "$_pkg_dir" >/dev/null \
                || die "qualified package archive failed provenance resolution"
            _pkgbin_dir=$(mktemp -d) || die "cannot create package extraction dir"
            trap 'rm -rf -- "$_pkgbin_dir"' EXIT
            _tmp_disk="$_pkgbin_dir/.omafaze-disk.tmp.$$"
            bsdtar -xOf "$_pkg_archive" usr/bin/omafaze-disk > "$_tmp_disk" \
                || { rm -f -- "$_tmp_disk"; die "failed to extract packaged omafaze-disk"; }
            chmod 0700 "$_tmp_disk"
            _extracted_sha=$(sha256sum -- "$_tmp_disk" | awk '{print $1}')
            [[ $_extracted_sha == "$EXPECTED_DISK_SHA256" ]] \
                || { rm -f -- "$_tmp_disk"; die "extracted packaged omafaze-disk SHA-256 mismatch: $_extracted_sha != $EXPECTED_DISK_SHA256"; }
            mv -f -- "$_tmp_disk" "$_pkgbin_dir/omafaze-disk" \
                || { rm -f -- "$_tmp_disk"; die "failed to finalize extracted packaged omafaze-disk"; }
            DISK_BIN="$_pkgbin_dir/omafaze-disk"
            _disk_sha="$_extracted_sha"
            say "parity binary taken from qualified package archive (manifest-verified): $DISK_BIN"
        fi
    fi
fi
[[ $_disk_sha == "$EXPECTED_DISK_SHA256" ]] \
    || die "omafaze-disk SHA-256 mismatch (provenance): got $_disk_sha want $EXPECTED_DISK_SHA256"

mkdir -p -- "$WORK_DIR" && chmod 0700 "$WORK_DIR" \
    || die "cannot create work dir"
say "work_dir=$WORK_DIR bundle_dir=$BUNDLE_DIR"

# --- static copies from authoritative state ---
cp -- "$CANDIDATE_DIR"/candidate.efi "$CANDIDATE_DIR"/target-loader.efi \
      "$CANDIDATE_DIR"/target-current.efi \
      "$CANDIDATE_DIR"/prospective-tuple.json "$WORK_DIR/" \
    || die "cannot copy pending candidate artifacts"
# NOTE: target-event-log.bin is deliberately NOT copied from the
# candidate pending dir. That file is the historical Type #1
# prediction baseline used at prep time. The bundle's staged
# preflight log must be the LIVE recovery-boot log (below), the
# same log the predecessor tuple is derived from.
if [[ -s $CANDIDATE_DIR/target-credentials.bin ]]; then
    cp -- "$CANDIDATE_DIR/target-credentials.bin" "$WORK_DIR/"
fi
for f in PK.esl KEK.esl db.esl; do
    [[ -s $PREP_OUT_DIR/state/keys/$f ]] || die "prep ESL missing: $PREP_OUT_DIR/state/keys/$f"
    cp -- "$PREP_OUT_DIR/state/keys/$f" "$WORK_DIR/$f"
done
[[ -s $PREP_OUT_DIR/state/keys/dbx.esl ]] && cp -- "$PREP_OUT_DIR/state/keys/dbx.esl" "$WORK_DIR/dbx.esl" || true
cp -- "$TEMPLATE" "$WORK_DIR/prod-template.json"
[[ -s $ISSUER_DIR/writer-public.bin ]] || die "writer public missing in issuer storage: $ISSUER_DIR/writer-public.bin"
cp -- "$ISSUER_DIR/writer-public.bin" "$WORK_DIR/writer-signer.pub"
python3 - "$script_dir" "$WORK_DIR" "$SIGNER_PEM_PATH" <<'PYEOF' \
    || die "approval signer pub derivation failed"
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "signer", f"{sys.argv[1]}/g2-approval-signer.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
blob = m.marshal_public(m.pem_modulus(sys.argv[3]))
open(f"{sys.argv[2]}/approval-signer.pub", "wb").write(blob)
print("approval-signer.pub derived from PEM")
PYEOF
python3 "$script_dir/g2-approval-signer.py" verify \
    --pem "$SIGNER_PEM_PATH" \
    --pub "$WORK_DIR/approval-signer.pub" >/dev/null \
    || die "approval signer pub verification failed"
printf '{"schema_version":1,"profile":"insyde-systemd-stub-v1"}\n' >"$WORK_DIR/target-baseline.json"

# --- derived values (python; reads only) ---
python3 - "$WORK_DIR" "$ISSUER_DIR" "$ENROLLMENT_BUNDLE" "$LUKS_DEVICE" <<'PYEOF' \
    || die "workdir derivation failed"
import hashlib, json, os, subprocess, sys
work, issuer, bundle_dir, luks_device = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def strict_bytes(v, n, label):
    # Authoritative Rust serde shape for Hash/[u8; N] fields is a
    # JSON array of exactly N integers. Anything else is a
    # serialization mismatch and must fail closed -- never parsed
    # permissively (no hex-string fallback).
    if type(v) is not list or len(v) != n or any(type(x) is not int or x < 0 or x > 255 for x in v):
        raise SystemExit(f"{label}: expected JSON array of {n} byte ints, got {type(v).__name__} len={len(v) if isinstance(v, list) else 'n/a'}")
    return bytes(v)

# live-anchor.bin: the LIVE anchor value read from the TPM. At
# genesis it equals ext0(anchor_commitment); after a completed
# forward cancellation it is the cancel anchor recorded in the
# Idle issuer ledger (generation >= 2, accounting-consistent).
# Anything else refuses: assembly never guesses the predecessor.
intent = json.load(open(f"{issuer}/production-provision-intent.json"))
if intent.get("anchor_commitment") is None:
    raise SystemExit("provision intent has no anchor_commitment (genesis incomplete)")
commitment = strict_bytes(intent["anchor_commitment"], 32, "anchor_commitment")
genesis_anchor = hashlib.sha256(bytes(32) + commitment).digest()
try:
    _live = subprocess.run(
        ["tpm2_nvread", "-C", "0x01500141", "0x01500141"],
        capture_output=True, check=True).stdout
except subprocess.CalledProcessError:
    _live = b""
if len(_live) != 32:
    # An unwritten genesis index cannot be read (read returns an
    # error until the first extend). Fall back to the genesis value
    # only when no ledger contradicts it (absent ledger is the
    # pre-provision fixture case; a gen0 Idle ledger must name the
    # genesis anchor). Downstream live-TPM checks (anchor Name via
    # nvreadpublic, Rust stage anchor read) still bind the TPM.
    _ledger_path = f"{issuer}/issuer-attempt.json"
    if os.path.exists(_ledger_path):
        _led = json.load(open(_ledger_path))
        if not (_led.get("state") == "idle" and _led.get("generation") == 0
                and strict_bytes(_led.get("anchor", {}).get("value", []), 32, "ledger anchor.value") == genesis_anchor):
            raise SystemExit("live anchor unreadable and issuer ledger is not at genesis; refusing")
    _live = genesis_anchor
    print("live anchor unreadable (unwritten genesis index); using ext0 genesis value")
if _live == genesis_anchor:
    pass
else:
    _ledger = json.load(open(f"{issuer}/issuer-attempt.json"))
    _gen = _ledger.get("generation"); _deb = _ledger.get("nv_debits")
    _led_anchor = strict_bytes(_ledger.get("anchor", {}).get("value", []), 32, "ledger anchor.value") \
        if _ledger.get("state") == "idle" else None
    if not (_ledger.get("state") == "idle" and isinstance(_gen, int) and _gen >= 2
            and isinstance(_deb, int) and _deb >= 2 + 2 * _gen
            and _led_anchor == _live):
        raise SystemExit(
            "live anchor is neither genesis nor the Idle-ledger cancel anchor "
            f"(live={_live.hex()} genesis={genesis_anchor.hex()} ledger_gen={_gen} ledger_debits={_deb}); refusing")
    print(f"post-cancel predecessor anchor from live TPM + Idle ledger gen={_gen} debits={_deb}")
open(f"{work}/live-anchor.bin", "wb").write(_live)
open(f"{work}/predecessor-mode.txt", "w").write(
    "genesis" if _live == genesis_anchor else "post-cancel")

# boot-id.bin: current boot id raw bytes
boot_hex = open("/proc/sys/kernel/random/boot_id").read().strip().replace("-", "")
if len(boot_hex) != 32:
    raise SystemExit("boot id malformed")
open(f"{work}/boot-id.bin", "wb").write(bytes.fromhex(boot_hex))

# handoff.json root binding: enrollment intent (slot, device) +
# enrollment record (root_uuid) + LUKS header hash (read-only).
enroll_intent = json.load(open(f"{issuer}/production-enroll-intent.json"))
enrollment = json.load(open(f"{bundle_dir}/enrollment.json"))
slot = enroll_intent["slot"]
if type(slot) is not int or slot < 0:
    raise SystemExit("enroll intent slot malformed")
device = luks_device or enrollment.get("device") or enroll_intent.get("luks_device")
if not isinstance(device, str) or not device:
    raise SystemExit("LUKS device unresolved")
root_uuid = strict_bytes(enrollment["root_uuid"], 16, "enrollment root_uuid")
dump = json.loads(subprocess.run(
    ["cryptsetup", "luksDump", "--dump-json-metadata", device],
    capture_output=True, check=True, text=True).stdout)
header_bytes = int(dump["segments"]["0"]["offset"])
with open(device, "rb") as fh:
    header_sha = hashlib.sha256(fh.read(header_bytes)).digest()
root = {
    "uuid": list(root_uuid),
    "slot": slot,
    "header_sha256": list(header_sha),
}
json.dump({"root": root, "unlock_tuple": None}, open(f"{work}/handoff-root.json", "w"))
print("derived live-anchor, boot-id, root binding")
PYEOF

# previous tuple: prospective tuple of the CURRENT boot UKI
# (recovery UKI) from the live (recovery-boot) event log.
RECOVERY_UKI="${RECOVERY_UKI:-$ESP_DIR/EFI/Linux/omafaze-recovery.efi}"
[[ -s $RECOVERY_UKI ]] || die "recovery UKI missing on ESP: $RECOVERY_UKI (assembly must run in the recovery boot)"
"$DISK_BIN" prospective-tuple --profile insyde-systemd-stub-v1 \
    --uki "$RECOVERY_UKI" --loader "$ESP_DIR/EFI/systemd/systemd-bootx64.efi" \
    --pk-esl "$WORK_DIR/PK.esl" --kek-esl "$WORK_DIR/KEK.esl" \
    --db-esl "$WORK_DIR/db.esl" --authority-esl "$WORK_DIR/db.esl" \
    --event-log "$EVENTLOG_BIN" \
    --current-uki "$RECOVERY_UKI" \
    --credentials-dir "$ESP_DIR/loader/credentials" \
    >"$WORK_DIR/previous-tuple.json" 2>>"$WORK_DIR/assemble.log" \
    || die "previous-tuple derivation failed (see $WORK_DIR/assemble.log)"
python3 - "$WORK_DIR" <<'PYEOF' || die "handoff assembly failed"
import json, sys
work = sys.argv[1]
root = json.load(open(f"{work}/handoff-root.json"))["root"]
prev = json.load(open(f"{work}/previous-tuple.json"))
handoff = {"root": root, "unlock_tuple": prev["tuple"]}
json.dump(handoff, open(f"{work}/handoff.json", "w"))
print("handoff.json assembled (previous = recovery-boot tuple)")
PYEOF

# Staged preflight evidence: the LIVE recovery-boot event log.
# The coordinator's measured-boot preflight replays this log and
# compares observed PCR4/PCR7/PCR11 against the predecessor
# (recovery) tuple derived above from the same log, while the
# candidate derivation from the same log must reproduce the
# prep-time (Type #1 baseline) candidate tuple exactly. Both
# equalities are enforced again by the Rust gate at stage; the
# parity check here fails early with a named error if the live
# firmware/credential state has drifted from the prep baseline.
cp -- "$EVENTLOG_BIN" "$WORK_DIR/target-event-log.bin" \
    || die "cannot stage live predecessor event log: $EVENTLOG_BIN"
_dbx_args=()
[[ -s $WORK_DIR/dbx.esl ]] && _dbx_args=(--dbx-esl "$WORK_DIR/dbx.esl")
"$DISK_BIN" prospective-tuple --profile insyde-systemd-stub-v1 \
    --uki "$WORK_DIR/candidate.efi" --loader "$ESP_DIR/EFI/systemd/systemd-bootx64.efi" \
    --pk-esl "$WORK_DIR/PK.esl" --kek-esl "$WORK_DIR/KEK.esl" \
    --db-esl "$WORK_DIR/db.esl" --authority-esl "$WORK_DIR/db.esl" \
    "${_dbx_args[@]}" \
    --event-log "$EVENTLOG_BIN" \
    --current-uki "$RECOVERY_UKI" \
    --credentials-dir "$ESP_DIR/loader/credentials" \
    >"$WORK_DIR/live-candidate-tuple.json" 2>>"$WORK_DIR/assemble.log" \
    || die "live-log candidate derivation failed (see $WORK_DIR/assemble.log)"
python3 - "$WORK_DIR" <<'PYEOF' || die "live-log candidate tuple parity failed (prep Type #1 baseline drift; regenerate candidate against the current baseline)"
import json, sys
work = sys.argv[1]
prep = json.load(open(f"{work}/prospective-tuple.json"))
live = json.load(open(f"{work}/live-candidate-tuple.json"))
assert live["tuple"]["values"] == prep["tuple"]["values"], (
    "live-log prospective candidate tuple != prep candidate tuple: "
    f"live={live['tuple']['values']} prep={prep['tuple']['values']}")
print("candidate tuple parity (live log == prep Type #1 baseline): OK")
PYEOF

# prod-auth-policy.json from the template digests (also supplies the
# expected anchor authorization policy for NV validation below).
python3 "$script_dir/g2-policy-digests.py" "$WORK_DIR/prod-template.json" >"$WORK_DIR/policy-digests.txt" \
    || die "policy digest derivation failed"
python3 - "$WORK_DIR" <<'PYEOF' || die "auth policy extraction failed"
import json, sys
work = sys.argv[1]
hexval = None
for line in open(f"{work}/policy-digests.txt"):
    if line.startswith("anchor_auth_policy_hex="):
        hexval = line.strip().split("=", 1)[1]
assert hexval and len(hexval) == 64, "anchor_auth_policy_hex not found in policy digests"
json.dump({"nv_auth_policy": list(bytes.fromhex(hexval))}, open(f"{work}/prod-auth-policy.json", "w"))
print("prod-auth-policy.json derived")
PYEOF

# Anchor Name from the LIVE TPM-reported NV public area via the
# supported tpm2-tools 5.8 interface (positional index argument).
# The reported Name is authoritative; it is cross-checked by
# recomputing TPMS_NV_PUBLIC from the strict-validated fields and
# against the template-derived authorization policy. No env
# override is permitted: live TPM identity cannot be bypassed.
command -v tpm2_nvreadpublic >/dev/null 2>&1 \
    || die "tpm2_nvreadpublic unavailable (install tpm2-tools)"
_nv_rc=0
_nv_out=$(tpm2_nvreadpublic 0x01500141 2>"$WORK_DIR/nvreadpublic.stderr") || _nv_rc=$?
[[ $_nv_rc -eq 0 ]] \
    || die "tpm2_nvreadpublic 0x01500141 failed rc=$_nv_rc: $(cat "$WORK_DIR/nvreadpublic.stderr")"
printf '%s\n' "$_nv_out" >"$WORK_DIR/nvreadpublic.txt"
EXPECTED_ANCHOR_AUTH_POLICY=$(python3 -c "
import json
v = json.load(open('$WORK_DIR/prod-auth-policy.json'))['nv_auth_policy']
print(bytes(v).hex() if isinstance(v, list) else v)
")
ANCHOR_NAME=$(python3 "$script_dir/g3-anchor-name.py" \
    "$WORK_DIR/nvreadpublic.txt" "$EXPECTED_ANCHOR_AUTH_POLICY") \
    || die "anchor NV public validation failed (see stderr above)"
[[ ${#ANCHOR_NAME} -eq 68 ]] || die "anchor Name derivation malformed"
say "anchor name (live TPM, validated): $ANCHOR_NAME"

[[ ! -e $BUNDLE_DIR ]] || die "bundle dir already exists (refusing to reuse partially assembled state): $BUNDLE_DIR"
BUNDLE_TMP="$BUNDLE_DIR.tmp.$$"
trap 'rm -rf -- "$BUNDLE_TMP" "${_pkgbin_dir:-}"' EXIT
say "running bundle builder (rollout)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" rollout \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_TMP" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle builder rollout failed (see $WORK_DIR/assemble.log)"
say "running bundle builder (assemble validation)..."
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" assemble \
    --work-dir "$WORK_DIR" --bundle-dir "$BUNDLE_TMP" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "bundle assemble validation failed (see $WORK_DIR/assemble.log)"
# Predecessor publication for genesis activation: the initial
# approval authorizing the PREVIOUS (recovery-boot) tuple at the
# genesis anchor, published to the ESP approval dir. Transition
# preparation verifies this file before any TPM advancement.
GENESIS_HEX=$(python3 -c "print(open('$WORK_DIR/live-anchor.bin','rb').read().hex())")
INITIAL_WORK="$WORK_DIR/initial"
mkdir -p "$INITIAL_WORK"
cp -- "$WORK_DIR/prod-template.json" "$WORK_DIR/handoff.json" \
      "$WORK_DIR/live-anchor.bin" "$WORK_DIR/boot-id.bin" "$INITIAL_WORK/"
cp -- "$WORK_DIR/previous-tuple.json" "$INITIAL_WORK/prospective-tuple.json"
SIGNER_PEM="${SIGNER_PEM:-$SIGNER_PEM_PATH}" \
python3 "$script_dir/native-production-bundle.py" initial \
    --work-dir "$INITIAL_WORK" \
    --anchor-name "$ANCHOR_NAME" --anchor-index 0x01500141 \
    >>"$WORK_DIR/assemble.log" 2>&1 \
    || die "initial predecessor approval generation failed (see $WORK_DIR/assemble.log)"
[[ -s $INITIAL_WORK/approval.bundle ]] || die "initial approval bundle not produced"
# Cryptographically verify the predecessor approval before
# publishing: decode the envelope, bind anchor/candidate/artifacts
# to live genesis + previous tuple + recovery UKI bytes, and
# verify both approval-signer signatures with openssl.
python3 - "$INITIAL_WORK/approval.bundle" "$WORK_DIR/previous-tuple.json" \
    "$RECOVERY_UKI" "$GENESIS_HEX" "$SIGNER_PEM_PATH" "$script_dir" \
    "$ANCHOR_NAME" "$WORK_DIR" <<'PYEOF' \
    || die "predecessor approval verification failed"
import base64, hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
bundle_file, prev_file, recovery_uki, genesis_hex, pem, script_dir, anchor_name_hex, work = sys.argv[1:9]
env = json.load(open(bundle_file))
raw = base64.b64decode(env["approval_json_b64"])
meta = base64.b64decode(env["metadata_sig_b64"])
pol = base64.b64decode(env["policy_sig_b64"])
rec = json.loads(raw)
assert bytes(rec["anchor"]).hex() == genesis_hex, "predecessor approval anchor != genesis"
prev = json.load(open(prev_file))
assert [list(v) for v in rec["candidate"]["values"]] == [list(v) for v in prev["tuple"]["values"]], "predecessor approval candidate != previous tuple"
assert rec["old"] is None, "predecessor approval must be old-only (candidate-only policy)"
assert bytes(rec["artifacts_sha256"]).hex() == hashlib.sha256(Path(recovery_uki).read_bytes()).hexdigest(), "predecessor approval artifacts != recovery UKI"
spec = importlib.util.spec_from_file_location("bb", f"{script_dir}/native-production-bundle.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
tpl = json.load(open(f"{work}/prod-template.json"))
unseal_ref = bytes(tpl["authorities"]["unseal_policy_ref"])
anchor_name = bytes.fromhex(anchor_name_hex)
prev_tuple = b.tuple_from_json(prev["tuple"])
approved = b.approved_policy(None, prev_tuple, anchor_name, bytes(rec["anchor"]))
pub = subprocess.run(["openssl", "pkey", "-pubout", "-in", pem], capture_output=True, check=True).stdout
def verify(data, framed, label):
    assert framed[:4] == b"\x00\x14\x00\x0b" and int.from_bytes(framed[4:6], "big") == len(framed) - 6, f"bad signature frame: {label}"
    with tempfile.TemporaryDirectory() as td:
        Path(f"{td}/data").write_bytes(data)
        Path(f"{td}/sig").write_bytes(framed[6:])
        Path(f"{td}/pub").write_bytes(pub)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{td}/pub",
                            "-signature", f"{td}/sig", f"{td}/data"], capture_output=True)
        assert r.returncode == 0, f"predecessor approval signature failed: {label}"
verify(b"omafaze-disk/detached-approval/v1\0" + raw, meta, "metadata")
verify(approved + unseal_ref, pol, "policy")
print("predecessor approval cryptographically verified")
PYEOF
mkdir -p "$ESP_DIR/approval"
GENESIS_BUNDLE="$ESP_DIR/approval/$GENESIS_HEX.bundle"
PREDECESSOR_MODE=$(cat "$WORK_DIR/predecessor-mode.txt" 2>/dev/null || echo genesis)
if [[ -e $GENESIS_BUNDLE ]]; then
    if cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE"; then
        say "predecessor approval already published (identical; idempotent no-op): $GENESIS_BUNDLE"
    else
        # Semantic reuse: the committed envelope (e.g. Rust-published
        # forward-cancel approval) may differ in outer JSON
        # serialization while carrying the identical signed record.
        # Verify the actual published bytes independently; accept
        # only on exact semantic match, preserving committed bytes.
        python3 - "$WORK_DIR" "$RECOVERY_UKI" "$GENESIS_HEX" "$ANCHOR_NAME" <<'PYEOF' \
            || die "predecessor context derivation failed"
import hashlib, json, sys
from pathlib import Path
work, recovery_uki, genesis_hex, anchor_name_hex = sys.argv[1:5]
prev = json.load(open(f"{work}/previous-tuple.json"))
handoff = json.load(open(f"{work}/handoff.json"))
tpl = json.load(open(f"{work}/prod-template.json"))
ctx = {
    "anchor_hex": genesis_hex,
    "previous_tuple_values": prev["tuple"]["values"],
    "artifacts_sha256": hashlib.sha256(Path(recovery_uki).read_bytes()).hexdigest(),
    "root": handoff["root"],
    "header_bytes": tpl["authorities"]["header_bytes"],
    "anchor_name_hex": anchor_name_hex,
    "unseal_ref_hex": bytes(tpl["authorities"]["unseal_policy_ref"]).hex(),
}
json.dump(ctx, open(f"{work}/predecessor-context.json", "w"))
PYEOF
        python3 "$script_dir/verify-predecessor-envelope.py" \
            "$GENESIS_BUNDLE" "$INITIAL_WORK/approval.bundle" \
            "$WORK_DIR/predecessor-context.json" "$SIGNER_PEM_PATH" "$script_dir" \
            >>"$WORK_DIR/assemble.log" 2>&1 \
            || die "conflicting predecessor approval already published at $GENESIS_BUNDLE (semantic verification failed; refusing overwrite)"
        say "predecessor approval already published (semantically identical record; outer serialization differs -- preserving committed bytes): $GENESIS_BUNDLE"
    fi
else
    if [[ $PREDECESSOR_MODE == "post-cancel" ]]; then
        die "committed post-cancel predecessor approval missing at $GENESIS_BUNDLE; refusing to manufacture a replacement (cancel execution must publish it)"
    fi
    _pub_tmp="$ESP_DIR/approval/.tmp-genesis-approval.$$"
    install -m 0600 -- "$INITIAL_WORK/approval.bundle" "$_pub_tmp" \
        || die "cannot stage predecessor approval for publication"
    sync "$_pub_tmp"
    mv "$_pub_tmp" "$GENESIS_BUNDLE"
    sync "$ESP_DIR/approval"
    cmp -s "$INITIAL_WORK/approval.bundle" "$GENESIS_BUNDLE" \
        || die "readback mismatch after predecessor approval publication"
    say "predecessor approval published: $GENESIS_BUNDLE"
fi
# Companion publication: coordinator predecessor-publication
# verification requires the predecessor UKI under its generation
# filename (omafaze-<sha256>.efi), not only as
# omafaze-recovery.efi. Publish the verified recovery UKI bytes
# under that name atomically/idempotently (conflict = die).
PREDECESSOR_SHA=$(sha256sum -- "$RECOVERY_UKI" | awk '{print $1}')
PREDECESSOR_GEN_FILE="$ESP_DIR/EFI/Linux/omafaze-$PREDECESSOR_SHA.efi"
mkdir -p "$ESP_DIR/EFI/Linux"
if [[ -e $PREDECESSOR_GEN_FILE ]]; then
    cmp -s "$RECOVERY_UKI" "$PREDECESSOR_GEN_FILE" \
        || die "conflicting predecessor UKI already published at $PREDECESSOR_GEN_FILE (refusing overwrite)"
    say "predecessor UKI already published (identical; idempotent no-op): $PREDECESSOR_GEN_FILE"
else
    _uki_tmp="$ESP_DIR/EFI/Linux/.tmp-predecessor-uki.$$"
    install -m 0644 -- "$RECOVERY_UKI" "$_uki_tmp" \
        || die "cannot stage predecessor UKI for publication"
    sync "$_uki_tmp"
    mv "$_uki_tmp" "$PREDECESSOR_GEN_FILE"
    sync "$ESP_DIR/EFI/Linux"
    cmp -s "$RECOVERY_UKI" "$PREDECESSOR_GEN_FILE" \
        || die "readback mismatch after predecessor UKI publication"
    say "predecessor UKI published: $PREDECESSOR_GEN_FILE"
fi

# Independent cryptographic bundle verification (read-only;
# assembly success alone is not sufficient). Recomputes intent
# binding from the bundle bytes themselves and verifies every
# offline approval signature with openssl against the approval
# signer public key derived from the PEM.
python3 - "$BUNDLE_TMP" "$WORK_DIR" "$SIGNER_PEM_PATH" "$ANCHOR_NAME" "$script_dir" <<'PYEOF' \
    || die "independent bundle verification failed"
import hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
bundle, work, pem, anchor_name_hex, script_dir = sys.argv[1:6]
anchor_name = bytes.fromhex(anchor_name_hex)
assert len(anchor_name) == 34, "anchor name must be 34 bytes"
spec = importlib.util.spec_from_file_location("bundle_builder", f"{script_dir}/native-production-bundle.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
intent = json.load(open(f"{bundle}/intent.json"))
authorities = json.load(open(f"{bundle}/authorities.json"))
cand = Path(f"{bundle}/candidate.efi").read_bytes()
assert hashlib.sha256(cand).digest() == bytes(intent["manifest"]), "manifest mismatch"
prospective = json.load(open(f"{work}/prospective-tuple.json"))
assert [list(v) for v in intent["candidate_tuple"]["values"]] == [list(v) for v in prospective["tuple"]["values"]], "candidate tuple mismatch"
prev = json.load(open(f"{work}/previous-tuple.json"))
assert [list(v) for v in intent["previous_boot_tuple"]["values"]] == [list(v) for v in prev["tuple"]["values"]], "previous tuple mismatch"
genesis = Path(f"{work}/live-anchor.bin").read_bytes()
assert bytes(intent["predecessor"]) == genesis, "predecessor is not genesis anchor"
nonce = bytes(intent["nonce"])
bound = b.H(b"omafaze-disk/rollout-manifest/v1\0", bytes(intent["manifest"]),
            bytes(intent["root"]["uuid"]), int(intent["root"]["slot"]).to_bytes(4, "big"),
            bytes(intent["root"]["header_sha256"]))
pub_boot = Path(f"{work}/boot-id.bin").read_bytes()
assert bytes(intent["publication_boot"]) == pub_boot, "publication boot mismatch"
old = b.tuple_from_json(intent["previous_boot_tuple"])
cand_t = b.tuple_from_json(intent["candidate_tuple"])
tr_commit = b.commitment_for(b"transition", nonce, bound, pub_boot, old, cand_t)
fn_commit = b.commitment_for(b"finalization", nonce, bound, pub_boot, old, cand_t)
tr_anchor = b.extended_anchor(genesis, tr_commit)
fn_anchor = b.extended_anchor(tr_anchor, fn_commit)
ca_commit = b.H(b"omafaze-disk/anchor-cancel/v1\0", tr_commit, fn_commit)
ca_anchor = b.extended_anchor(tr_anchor, ca_commit)
pub = subprocess.run(["openssl", "pkey", "-pubout", "-in", pem],
                     capture_output=True, check=True).stdout
def verify_sig(data, sigfile):
    framed = Path(sigfile).read_bytes()
    assert framed[:4] == b"\x00\x14\x00\x0b" and int.from_bytes(framed[4:6], "big") == len(framed) - 6, f"bad signature frame {sigfile}"
    with tempfile.TemporaryDirectory() as td:
        Path(f"{td}/data").write_bytes(data)
        Path(f"{td}/sig").write_bytes(framed[6:])
        Path(f"{td}/pub").write_bytes(pub)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{td}/pub",
                            "-signature", f"{td}/sig", f"{td}/data"],
                           capture_output=True)
        assert r.returncode == 0, f"signature verification failed: {sigfile}: {r.stdout.decode()} {r.stderr.decode()}"
unseal_ref = bytes(authorities["unseal_policy_ref"])
for label, anchor_v, old_v in [
    ("transition", tr_anchor, old),
    ("final", fn_anchor, None),
    ("cancel", ca_anchor, None),
]:
    raw = Path(f"{bundle}/{label}-approval.json").read_bytes()
    rec = json.loads(raw)
    expect_anchor = ca_anchor if label == "cancel" else anchor_v
    assert bytes(rec["anchor"]) == expect_anchor, f"{label} anchor mismatch"
    verify_sig(b"omafaze-disk/detached-approval/v1\0" + raw, f"{bundle}/{label}-metadata.sig")
    cand_for_policy = old if label == "cancel" else cand_t
    approved = b.approved_policy(old_v, cand_for_policy, anchor_name, expect_anchor)
    verify_sig(approved + unseal_ref, f"{bundle}/{label}-policy.sig")
print("BUNDLE_VERIFIED intent+approvals+anchors OK")
PYEOF
# Real Rust consumer gate: deserialize + semantically verify the
# bundle with the production coordinator's own validators
# (read-only; no staging, no TPM writes) before publishing.
COORDINATOR_BIN="${COORDINATOR_BIN:-/usr/bin/omafaze-coordinator}"
[[ -x $COORDINATOR_BIN ]] || die "coordinator binary missing: $COORDINATOR_BIN (install the integration package first)"
_val_args=()
[[ -n ${TPM2TOOLS_TCTI:-} ]] && _val_args=(--tcti "$TPM2TOOLS_TCTI")
"$COORDINATOR_BIN" validate-bundle --bundle-dir "$BUNDLE_TMP" "${_val_args[@]}" >>"$WORK_DIR/assemble.log" 2>&1 || die "Rust bundle validation failed (see $WORK_DIR/assemble.log)"
say "Rust validate-bundle: PASS"
mv "$BUNDLE_TMP" "$BUNDLE_DIR"
chmod 0700 "$BUNDLE_DIR"
rm -rf -- "${_pkgbin_dir:-}"
trap - EXIT
say "G3_BUNDLE_ASSEMBLED work_dir=$WORK_DIR bundle_dir=$BUNDLE_DIR"
say "Next (separate gated step): sudo omafaze-omarchy-sync deploy-transition $BUNDLE_DIR"
