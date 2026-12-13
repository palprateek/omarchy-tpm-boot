#!/usr/bin/env bash
# Stage 1 calibration: observe one-shot boot PCRs and compare with the
# prediction transcript. Read-only against the TPM (pcrread/eventlog);
# writes only under OBSERVE_DIR (off-ESP).
#
# Env: CALIB_DIR (required; contains prediction.txt),
#      OBSERVE_DIR (required; off-ESP, created 0700),
#      PCRS_FILE / EVENTLOG_FILE: isolated-test overrides naming a
#        pre-captured `tpm2_pcrread` output / eventlog YAML. Unset in
#        production (live TPM reads are used).
# Exit 0 (CALIBRATION_MATCH) iff PCR 7 and PCR 11 match predictions and
# PCR 4 / PCR 12 each match one documented hypothesis. PCR 9 is
# reported informationally (firmware replay may legitimately drift).
set -Eeuo pipefail
umask 077

[[ -n ${CALIB_DIR:-} && -f ${CALIB_DIR:-}/prediction.txt ]] \
    || { echo "FAILED: CALIB_DIR must contain prediction.txt" >&2; exit 1; }
[[ -n ${OBSERVE_DIR:-} ]] || { echo "FAILED: OBSERVE_DIR required (off-ESP evidence dir)" >&2; exit 1; }
case "$OBSERVE_DIR" in
    /boot|/boot/*) echo "FAILED: OBSERVE_DIR must be off-ESP" >&2; exit 1 ;;
esac
mkdir -p -- "$OBSERVE_DIR"
chmod 0700 "$OBSERVE_DIR"

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
predictor="$script_dir/predict-physical-uki-pcr.py"

pred() { awk -F= -v k="$1" '$1==k{print $2; exit}' "$CALIB_DIR/prediction.txt" | awk '{print $1}'; }

if [[ -n ${PCRS_FILE:-} ]]; then
    [[ -f $PCRS_FILE ]] || { echo "FAILED: PCRS_FILE missing: $PCRS_FILE" >&2; exit 1; }
    cp -- "$PCRS_FILE" "$OBSERVE_DIR/pcrread.txt"
else
    command -v tpm2_pcrread >/dev/null 2>&1 || { echo "FAILED: tpm2_pcrread not found" >&2; exit 1; }
    tpm2_pcrread sha256:4,7,9,11,12 >"$OBSERVE_DIR/pcrread.txt"
fi

observed_pcr() {
    # tpm2_pcrread output: "  4 : 0xAB..." lines (hex may be lower/upper).
    awk -v idx="$1" '$1==idx":" || $1==idx {gsub(/^0x/,"",$NF); print tolower($NF); exit}' "$OBSERVE_DIR/pcrread.txt"
}

if [[ -n ${EVENTLOG_FILE:-} ]]; then
    [[ -f $EVENTLOG_FILE ]] || { echo "FAILED: EVENTLOG_FILE missing: $EVENTLOG_FILE" >&2; exit 1; }
    cp -- "$EVENTLOG_FILE" "$OBSERVE_DIR/eventlog.yaml"
else
    command -v tpm2_eventlog >/dev/null 2>&1 || { echo "FAILED: tpm2_eventlog not found" >&2; exit 1; }
    tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements >"$OBSERVE_DIR/eventlog.yaml"
fi

# PCR 11 sequencing: distinguish the early-unlock value (stub
# section sequence, before any systemd-pcrphase extension) from
# post-login extensions. The event log's PCR 11 digests must equal
# the candidate's stub section digests, optionally followed in
# order by sha256("sysinit") and sha256("ready"). Intermediate fold
# values are reported so the unlock-time value (after the last stub
# event) is distinguishable from after-sysinit and after-ready
# (live) values regardless of when userspace read the PCR.
p11_seq_status="unchecked"
p11_unlock=""; p11_after_sysinit=""; p11_after_ready=""
if [[ -f $CALIB_DIR/candidate.efi && -f $predictor ]]; then
    if python3 - "$predictor" "$CALIB_DIR/candidate.efi" "$OBSERVE_DIR/eventlog.yaml" \
        >"$OBSERVE_DIR/pcr11-sequence.txt" 2>"$OBSERVE_DIR/pcr11-sequence.err" <<'PYEOF'
import hashlib, importlib.util, sys
spec = importlib.util.spec_from_file_location("predictor", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
data = open(sys.argv[2], "rb").read()
events = mod.parse_yaml_events(open(sys.argv[3]).read())
log11 = [d for pcr, t, d in events if pcr == 11 and t != "EV_NO_ACTION"]
secs, _ = mod.pe_sections(data)
stub = []
for target in mod.PCR11_SECTIONS:
    if target not in secs:
        continue
    vsize, _raw, rp = secs[target]
    if vsize == 0:
        continue
    stub.append(hashlib.sha256(target + b"\0").digest())
    stub.append(hashlib.sha256(data[rp:rp + vsize]).digest())
sysinit = hashlib.sha256(b"sysinit").digest()
ready = hashlib.sha256(b"ready").digest()

def fold(ds):
    v = bytes(32)
    for d in ds:
        v = mod.ext(v, d)
    return v.hex()

seq = "mismatch"
if log11 == stub:
    seq = "match-stub-only"
elif log11 == stub + [sysinit]:
    seq = "match-after-sysinit"
elif log11 == stub + [sysinit, ready]:
    seq = "match-after-ready"
print(f"PCR11_LOG_SEQUENCE={seq}")
print(f"PCR11_LOG_EVENTS={len(log11)}")
print(f"PCR11_UNLOCK_STUB={fold(stub)}")
print(f"PCR11_AFTER_SYSINIT={fold(stub + [sysinit])}")
print(f"PCR11_AFTER_READY={fold(stub + [sysinit, ready])}")
PYEOF
    then
        p11_seq_status=$(awk -F= '$1=="PCR11_LOG_SEQUENCE"{print $2}' "$OBSERVE_DIR/pcr11-sequence.txt")
        p11_unlock=$(awk -F= '$1=="PCR11_UNLOCK_STUB"{print $2}' "$OBSERVE_DIR/pcr11-sequence.txt")
        p11_after_sysinit=$(awk -F= '$1=="PCR11_AFTER_SYSINIT"{print $2}' "$OBSERVE_DIR/pcr11-sequence.txt")
        p11_after_ready=$(awk -F= '$1=="PCR11_AFTER_READY"{print $2}' "$OBSERVE_DIR/pcr11-sequence.txt")
    else
        echo "NOTE: PCR11 sequence analysis failed; see pcr11-sequence.err" >&2
    fi
fi

failures=0
check() { # label observed expected_a expected_b(or -)
    local label="$1" obs="$2" expa="$3" expb="${4:--}"
    if [[ -z $obs ]]; then
        echo "MISSING $label observed PCR value"
        failures=$((failures + 1))
    elif [[ $obs == "$expa" ]]; then
        echo "MATCH $label (hypothesis A)"
    elif [[ $expb != "-" && $obs == "$expb" ]]; then
        echo "MATCH $label (hypothesis B)"
    else
        echo "MISMATCH $label observed=$obs expected_A=$expa expected_B=$expb"
        failures=$((failures + 1))
    fi
}

{
    echo "observed:"
    for i in 4 7 9 11 12; do echo "PCR$i=$(observed_pcr "$i")"; done
    echo "comparison:"
} >"$OBSERVE_DIR/comparison.txt"

check PCR7 "$(observed_pcr 7)" "$(pred PCR7_pred)" >>"$OBSERVE_DIR/comparison.txt"
# PCR11 observed after userspace startup includes systemd-pcrphase
# extensions (sysinit+ready); accept either the unlock-time stub value
# or the predicted live value, labelled accordingly.
p11_obs=$(observed_pcr 11); p11_stub=$(pred PCR11_pred); p11_live=$(pred PCR11_live_pred)
if [[ -n $p11_obs && $p11_obs == "$p11_stub" && -n $p11_stub ]]; then
    echo "MATCH PCR11 (unlock-time stub value)" >>"$OBSERVE_DIR/comparison.txt"
elif [[ -n $p11_obs && $p11_obs == "$p11_live" && -n $p11_live ]]; then
    echo "MATCH PCR11 (live after pcrphase sysinit+ready)" >>"$OBSERVE_DIR/comparison.txt"
else
    echo "MISMATCH PCR11 observed=$p11_obs stub_pred=$p11_stub live_pred=$p11_live" >>"$OBSERVE_DIR/comparison.txt"
    failures=$((failures + 1))
fi
{
    echo "PCR11_LOG_SEQUENCE=$p11_seq_status"
    echo "PCR11_UNLOCK_STUB=$p11_unlock"
    echo "PCR11_AFTER_SYSINIT=$p11_after_sysinit"
    echo "PCR11_AFTER_READY=$p11_after_ready"
    lock_hint=""
    [[ -n $p11_obs && -n $p11_unlock && $p11_obs == "$p11_unlock" ]] && lock_hint="observed-live equals unlock-time stub value (no pcrphase extension reached yet at read time)"
    echo "PCR11_STAGE_NOTE early-unlock=PCR11_UNLOCK_STUB post-sysinit=PCR11_AFTER_SYSINIT post-login-live=PCR11_AFTER_READY ${lock_hint}"
} >>"$OBSERVE_DIR/comparison.txt"
case "$p11_seq_status" in
    match-*) ;;
    unchecked) echo "NOTE PCR11 log sequence unchecked (candidate/predictor unavailable)" >>"$OBSERVE_DIR/comparison.txt" ;;
    *) echo "MISMATCH PCR11 log sequence status=$p11_seq_status" >>"$OBSERVE_DIR/comparison.txt"; failures=$((failures + 1)) ;;
esac
# Journal timing (informational): ordering of pcrphase vs cryptsetup
# in the initramfs/boot journal corroborates the log sequencing.
if command -v journalctl >/dev/null 2>&1; then
    journalctl -b -o short-iso --no-pager 2>/dev/null \
        | grep -E "systemd-pcrphase|cryptsetup" | head -n 20 \
        >>"$OBSERVE_DIR/comparison.txt" || true
fi
check PCR4 "$(observed_pcr 4)" "$(pred PCR4_pred)" >>"$OBSERVE_DIR/comparison.txt"
check PCR12 "$(observed_pcr 12)" "$(pred PCR12_pred)" >>"$OBSERVE_DIR/comparison.txt"
echo "INFO PCR9 observed=$(observed_pcr 9) replay_pred=$(pred PCR9_replay)" >>"$OBSERVE_DIR/comparison.txt"

cat "$OBSERVE_DIR/comparison.txt"
sha256sum -- "$OBSERVE_DIR/pcrread.txt" "$OBSERVE_DIR/eventlog.yaml" "$OBSERVE_DIR/comparison.txt" \
    >"$OBSERVE_DIR/observed-sha256.txt" 2>/dev/null || true

if [[ $failures -eq 0 ]]; then
    echo "CALIBRATION_MATCH evidence=$OBSERVE_DIR/comparison.txt"
    exit 0
fi
echo "CALIBRATION_MISMATCH failures=$failures evidence=$OBSERVE_DIR/comparison.txt" >&2
exit 1
