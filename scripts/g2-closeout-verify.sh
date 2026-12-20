#!/usr/bin/env bash
# G2 closeout verification (READ-ONLY). One operator command:
#
#   sudo bash scripts/g2-closeout-verify.sh
#
# Verifies the exact post-provisioning state without mutating
# anything: inventories == baseline + the four production objects
# (NV 27 / persistent 8 on the Gate 8 host), persistent count ==
# TPM2_PT_HR_PERSISTENT, NV property semantics reported, ledger
# idle/generation 0/debits 2, genesis anchor/witness values ==
# extended intent commitments, live TPM values == ledger,
# authorization policies == independent Python mirror AND live
# TPM nvreadpublic, writer/delete Names == TPM readpublic and
# stored publics, LUKS slots/tokens exactly preserved, approval
# signer PEM/pub verify + permissions, loader.conf pin + staged
# artifacts absent. Writes only its report under OUT_DIR.
# Exit 0 iff G2_CLOSEOUT_VERIFIED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g2-closeout-$(date +%Y%m%d%H%M%S)}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
APPROVAL_DIR="${G2_APPROVAL_SIGNER_DIR:-/var/lib/omafaze-disk/issuer-approval}"
ESP_DIR="${ESP_DIR:-/boot}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
[[ -n ${EXPECTED_LOADER_CONF_SHA256:-} ]] || { echo "FAILED: EXPECTED_LOADER_CONF_SHA256 must be set explicitly (generation-specific pin; no stale default)" >&2; exit 1; }
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"
PROD_ANCHOR_INDEX="0x01500141"
PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"
PROD_DELETE_HANDLE="0x81000142"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw" "$OUT_DIR/verified-scripts"
chmod 0700 "$OUT_DIR/verified-scripts"
for _h in g2-policy-digests.py g2-approval-signer.py lib-efivar-db.sh; do
    install -m 0600 -- "$script_dir/$_h" "$OUT_DIR/verified-scripts/$_h" \
        || { echo "FAILED: cannot stage $_h" >&2; exit 1; }
done
REPORT="$OUT_DIR/closeout-report.txt"
ERRLOG="$OUT_DIR/closeout-stderr.log"
: >"$REPORT"; : >>"$ERRLOG"
BLOCKERS=()
say() { echo "$*" | tee -a "$REPORT"; }
block() { say "BLOCKER: $*"; BLOCKERS+=("$1"); }
section() { say ""; say "== $* =="; }
CAP_OUT=""
capture_cmd() {
    local label="$1"; shift
    CAP_OUT=$("$@" 2>>"$ERRLOG")
    local rc=$?
    if [[ $rc -ne 0 ]]; then block "$label command failed rc=$rc ($*)"; CAP_OUT=""; return 1; fi
    if [[ -z $CAP_OUT ]]; then block "$label produced empty output ($*)"; return 1; fi
    local slug
    slug=$(printf '%s' "$label" | tr ' ' '-' | tr -cd 'a-zA-Z0-9._-')
    printf '%s\n' "$CAP_OUT" >"$OUT_DIR/raw/$slug.txt"
    printf '%s\n' "$CAP_OUT" | tee -a "$REPORT" >/dev/null
    return 0
}

say "g2_closeout_verify=1"
say "out_dir=$OUT_DIR issuer_dir=$ISSUER_DIR"
[[ $EUID -eq 0 ]] || say "NOTE: not running as root; issuer/TPM reads may be incomplete"
for tool in tpm2_getcap tpm2_nvreadpublic tpm2_nvread tpm2_readpublic cryptsetup lsblk python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || block "required tool missing: $tool"
done

# ---------- inventories ----------
section "inventories (expected exactly baseline + production objects)"
nv_raw="$OUT_DIR/raw/tpm2_getcap-handles-nv-index.txt"
pers_raw="$OUT_DIR/raw/tpm2_getcap-handles-persistent.txt"
props_var_raw="$OUT_DIR/raw/tpm2_getcap-properties-variable.txt"
capture_cmd "tpm2_getcap handles-nv-index" tpm2_getcap handles-nv-index || true
capture_cmd "tpm2_getcap handles-persistent" tpm2_getcap handles-persistent || true
capture_cmd "tpm2_getcap properties-variable" tpm2_getcap properties-variable || true
hr_persistent=$(grep -E '^TPM2_PT_HR_PERSISTENT:' "$props_var_raw" 2>/dev/null | awk '{print $2}' || true)
hr_nv=$(grep -E '^TPM2_PT_HR_NV_INDEX:' "$props_var_raw" 2>/dev/null | awk '{print $2}' || true)
say "property counts: HR_PERSISTENT=${hr_persistent:-missing} HR_NV_INDEX=${hr_nv:-missing} (NV property excludes TPM-defined indices; enumerated set is authoritative)"
if [[ -s $nv_raw && -s $pers_raw ]]; then
    if python3 - "$nv_raw" "$pers_raw" "$hr_persistent" "$hr_nv" \
        "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
        "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-inventory.txt"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[5]) | {int(sys.argv[7], 16), int(sys.argv[8], 16)}
want_pers = csv(sys.argv[6]) | {int(sys.argv[9], 16), int(sys.argv[10], 16)}
print(f"nv_index_count={len(nv)} persistent_handle_count={len(pers)}")
ok = True
if nv != want_nv:
    print(f"inventory_mismatch nv missing={[hex(v) for v in sorted(want_nv-nv)]} extra={[hex(v) for v in sorted(nv-want_nv)]}"); ok = False
if pers != want_pers:
    print(f"inventory_mismatch persistent missing={[hex(v) for v in sorted(want_pers-pers)]} extra={[hex(v) for v in sorted(pers-want_pers)]}"); ok = False
def as_int(v):
    try: return int(v, 0)
    except (ValueError, TypeError): return None
hrp, hrn = as_int(sys.argv[3]), as_int(sys.argv[4])
if hrp is None or len(pers) != hrp:
    print(f"persistent_crosscheck_error parsed={len(pers)} HR_PERSISTENT={sys.argv[3]}"); ok = False
if hrn is None or len(nv) < hrn:
    print(f"nv_crosscheck_error parsed={len(nv)} HR_NV_INDEX={sys.argv[4]}"); ok = False
sys.exit(0 if ok else 1)
PYEOF
    then
        say "inventory exact match (baseline + production objects): PASS"
    else
        block "inventory mismatch (see parsed-inventory.txt)"
    fi
else
    block "inventory raw evidence missing"
fi

# ---------- ledger / intent / enrollment ----------
section "ledger, genesis commitments, enrollment"
ledger="$ISSUER_DIR/issuer-attempt.json"
intent="$ISSUER_DIR/production-provision-intent.json"
enroll="$ISSUER_DIR/issuer-enrollment.json"
for f in "$ledger" "$intent" "$enroll"; do
    [[ -s $f ]] || block "issuer artifact missing: $f"
done
if [[ -s $ledger && -s $intent && -s $enroll ]]; then
    if ! python3 - "$ledger" "$intent" "$enroll" "$OUT_DIR/verified-scripts/g2-policy-digests.py" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-ledger.txt"
import hashlib, importlib.util, json, sys
ledger = json.load(open(sys.argv[1]))
intent = json.load(open(sys.argv[2]))
enroll = json.load(open(sys.argv[3]))
spec = importlib.util.spec_from_file_location("pd", sys.argv[4])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
assert ledger.get("state") == "idle", f"ledger state={ledger.get('state')}"
assert ledger.get("generation") == 0, f"generation={ledger.get('generation')}"
assert ledger.get("nv_debits") == 2, f"nv_debits={ledger.get('nv_debits')}"
assert intent["nv_debits"] == 2 and intent["anchor_genesis_done"] and intent["witness_genesis_done"] and intent["complete"], "intent incomplete"
def ext0(c): return hashlib.sha256(bytes(32) + bytes(c)).digest()
assert bytes(ledger["anchor"]["value"]) == ext0(intent["anchor_commitment"]), "anchor != genesis commitment"
assert bytes(ledger["witness"]["value"]) == ext0(intent["witness_commitment"]), "witness != genesis commitment"
enroll_bytes = open(sys.argv[3], "rb").read()
# enrollment fingerprint is over the serialized Enrollment struct;
# the stored file is that serialization.
assert bytes(ledger["enrollment"]) == hashlib.sha256(enroll_bytes).digest(), "ledger enrollment fingerprint mismatch"
anchor_auth = m.authorization_policy(enroll["authorities"]["anchor_policy"])
witness_auth = m.authorization_policy(enroll["witness_policy"])
assert bytes(enroll["anchor"]["authorization_policy"]) == anchor_auth, "anchor authPolicy != mirror"
assert bytes(enroll["witness"]["authorization_policy"]) == witness_auth, "witness authPolicy != mirror"
print(f"anchor_auth_policy_hex={anchor_auth.hex()}")
print(f"witness_auth_policy_hex={witness_auth.hex()}")
print("ledger/genesis/policy verification: PASS")
PYEOF
    then
        block "ledger/genesis/policy verification failed (see parsed-ledger.txt)"
    fi
    anchor_auth=$(grep -oE 'anchor_auth_policy_hex=[0-9a-f]{64}' "$OUT_DIR/parsed-ledger.txt" | cut -d= -f2 || true)
    witness_auth=$(grep -oE 'witness_auth_policy_hex=[0-9a-f]{64}' "$OUT_DIR/parsed-ledger.txt" | cut -d= -f2 || true)

    # Live values + authPolicies from TPM.
    nv_listing=$(tpm2_nvreadpublic 2>>"$ERRLOG") || nv_listing=""
    printf '%s\n' "$nv_listing" >"$OUT_DIR/raw/post-nvreadpublic.txt"
    if [[ -z $nv_listing ]]; then block "tpm2_nvreadpublic failed/empty"; fi
    for pair in "anchor:$PROD_ANCHOR_INDEX" "witness:$PROD_WITNESS_INDEX"; do
        IFS=: read -r lbl idx <<<"$pair"
        want_val=$(python3 -c "
import hashlib, json, sys
led = json.load(open(sys.argv[1])); inten = json.load(open(sys.argv[2]))
v = led['$lbl']['value'] if '$lbl' in led else None
print(bytes(v).hex() if v else '')
" "$ledger" "$intent" 2>>"$ERRLOG" || true)
        live_hex=""
        if tpm2_nvread -C "$idx" -s 32 -o "$OUT_DIR/raw/nv-$lbl.bin" "$idx" 2>>"$ERRLOG" \
            && [[ $(stat -c%s -- "$OUT_DIR/raw/nv-$lbl.bin") -eq 32 ]]; then
            live_hex=$(od -An -tx1 -v "$OUT_DIR/raw/nv-$lbl.bin" | tr -d ' \n')
        fi
        if [[ -n $want_val && $live_hex == "$want_val" ]]; then
            say "$lbl live value matches ledger: PASS"
        else
            block "$lbl live value mismatch/unreadable (live=${live_hex:-empty} ledger=${want_val:-missing})"
        fi
    done
    if [[ -n $anchor_auth && -n $witness_auth && -s $OUT_DIR/raw/post-nvreadpublic.txt ]]; then
        if ! python3 - "$OUT_DIR/raw/post-nvreadpublic.txt" "$PROD_ANCHOR_INDEX" "$anchor_auth" "$PROD_WITNESS_INDEX" "$witness_auth" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import re, sys
text = open(sys.argv[1]).read()
blocks = {}
cur = None
for line in text.splitlines():
    mm = re.match(r"^(0x[0-9a-fA-F]+):\s*$", line)
    if mm:
        cur = int(mm.group(1), 16); blocks[cur] = {}; continue
    mm = re.match(r"\s+authorization policy:\s*([0-9a-fA-F]+)\s*$", line)
    if mm and cur is not None:
        blocks[cur]["authpolicy"] = mm.group(1).lower()
for label, raw, want in (("anchor", sys.argv[2], sys.argv[3]), ("witness", sys.argv[4], sys.argv[5])):
    got = blocks.get(int(raw, 16), {}).get("authpolicy")
    assert got == want.lower(), f"{label} authPolicy mismatch: {got} != {want.lower()}"
    print(f"{label} authPolicy matches TPM: PASS")
PYEOF
        then
            block "TPM authPolicy verification failed"
        fi
    else
        block "authPolicy verification inputs missing (parsed ledger or nvreadpublic)"
    fi
fi

# ---------- signer Names ----------
section "signer public Names"
signer_intent="$ISSUER_DIR/production-signer-intent.json"
if [[ -s $signer_intent ]]; then
    for pair in "writer:$PROD_WRITER_HANDLE:writer-public.bin:writer_name" "delete:$PROD_DELETE_HANDLE:delete-public.bin:delete_name"; do
        IFS=: read -r lbl handle pubfile namefield <<<"$pair"
        want_name=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(bytes(d[sys.argv[2]]).hex() if d.get(sys.argv[2]) else '')" "$signer_intent" "$namefield" 2>>"$ERRLOG" || true)
        pub_path="$ISSUER_DIR/$pubfile"
        file_digest=""
        if [[ -s $pub_path ]]; then
            file_digest=$(python3 -c "
import hashlib, sys
d = open(sys.argv[1],'rb').read()
body = d[2:] if len(d) >= 2 and int.from_bytes(d[:2],'big') == len(d)-2 else d
print(hashlib.sha256(body).hexdigest())
" "$pub_path" 2>>"$ERRLOG" || true)
        fi
        got_name=""
        if rn=$(tpm2_readpublic -c "$handle" 2>>"$ERRLOG"); then
            tok=$(printf '%s' "$rn" | grep -E '^name:' | awk '{print $2}' || true)
            tok_hex="${tok#0x}"; tok_hex=$(printf '%s' "$tok_hex" | tr '[:upper:]' '[:lower:]')
            got_name="${tok_hex:4}"
        fi
        if [[ -n $want_name && $want_name == "$file_digest" && $want_name == "$got_name" ]]; then
            say "$lbl Name verified (intent == stored public == TPM readpublic): $want_name"
        else
            block "$lbl Name mismatch (intent=$want_name file=$file_digest readpublic=$got_name)"
        fi
    done
else
    block "signer intent missing: $signer_intent"
fi

# ---------- approval signer ----------
section "approval signer"
APPROVAL_PEM="$APPROVAL_DIR/signer.pem"
APPROVAL_PUB="$APPROVAL_DIR/approval-signer.pub"
if [[ -f $APPROVAL_PEM && -f $APPROVAL_PUB ]]; then
    pem_mode=$(stat -c%a -- "$APPROVAL_PEM")
    dir_mode=$(stat -c%a -- "$APPROVAL_DIR")
    say "approval_dir mode=$dir_mode pem mode=$pem_mode owner=$(stat -c%U -- "$APPROVAL_PEM")"
    [[ $pem_mode == "600" ]] || block "approval PEM mode is $pem_mode (want 600)"
    [[ $dir_mode == "700" ]] || block "approval dir mode is $dir_mode (want 700)"
    if signer_out=$(python3 "$OUT_DIR/verified-scripts/g2-approval-signer.py" verify --pem "$APPROVAL_PEM" --pub "$APPROVAL_PUB" 2>>"$ERRLOG"); then
        printf '%s\n' "$signer_out" | tee -a "$REPORT" >/dev/null
        digest=$(printf '%s' "$signer_out" | grep -oE 'name_digest_hex=[0-9a-f]{64}' | cut -d= -f2)
        enroll_digest=$(python3 -c "import json,sys; print(bytes(json.load(open(sys.argv[1]))['authorities']['approval_signer']).hex())" "$enroll" 2>>"$ERRLOG" || true)
        if [[ -n $digest && $digest == "$enroll_digest" ]]; then
            say "approval signer Name matches enrollment: $digest"
        else
            block "approval signer Name != enrollment (derived=$digest enrollment=$enroll_digest)"
        fi
    else
        block "approval signer verification failed (PEM/pub mismatch)"
    fi
    say "NOTE: approval PEM is the long-term approval authority; ensure an encrypted offline backup exists (loss = re-enrollment required for future approvals)."
else
    block "approval signer material missing at $APPROVAL_DIR"
fi

# ---------- LUKS + ESP ----------
section "LUKS and ESP preservation"
row=$(lsblk -nro UUID,NAME,FSTYPE 2>>"$ERRLOG" | awk '$3=="crypto_LUKS"{print; exit}')
luks_uuid=$(printf '%s' "$row" | awk '{print $1}')
luks_part=$(printf '%s' "$row" | awk '{print $2}')
say "luks_uuid=$luks_uuid expected=$EXPECTED_LUKS_UUID"
if [[ $luks_uuid == "$EXPECTED_LUKS_UUID" && -n $luks_part ]]; then
    if cryptsetup luksDump --dump-json-metadata "/dev/$luks_part" >"$OUT_DIR/post-luks.json" 2>>"$ERRLOG" && [[ -s $OUT_DIR/post-luks.json ]]; then
        if ! python3 - "$OUT_DIR/post-luks.json" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import json, sys
d = json.load(open(sys.argv[1]))
ks = sorted(int(k) for k in d.get("keyslots", {}))
def _norm_ks(v):
    return sorted(int(x) for x in (v or []))
toks = {int(k): (v.get("type"), _norm_ks(v.get("keyslots"))) for k, v in d.get("tokens", {}).items()}
assert ks == [0, 1, 2], f"keyslots={ks}"
assert toks == {0: ("systemd-tpm2", [1]), 1: ("systemd-tpm2", [2])}, f"tokens={toks}"
print("LUKS slots 0/1/2 + tokens 0/1 preserved: PASS")
PYEOF
        then
            block "LUKS slot/token preservation check failed"
        fi
    else
        block "post luksDump failed/empty"
    fi
else
    block "LUKS UUID mismatch (found=${luks_uuid:-none})"
fi
loader_conf="$ESP_DIR/loader/loader.conf"
if [[ -f $loader_conf ]]; then
    lc=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    say "loader.conf sha256=$lc expected=$EXPECTED_LOADER_CONF_SHA256"
    [[ $lc == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from pin"
else
    block "loader.conf missing"
fi
for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    [[ ! -e $staged ]] || block "staged calibration artifact present: $staged"
done
say "staged calibration artifacts absent: checked"

section "verdict"
if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G2_CLOSEOUT_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "G2_CLOSEOUT_VERIFIED generation=0 nv_debits=2 inventories=baseline+production"
say "report=$REPORT"
