#!/usr/bin/env bash
# G3 post-enrollment verification (READ-ONLY). One operator command:
#
#   sudo env PRE_LUKS_JSON=/var/lib/omafaze-g3-enroll-<ts>/pre-luks.json \
#     ENROLLMENT_BUNDLE=/var/lib/omafaze-g3-enroll-<ts>/enrollment-bundle \
#     bash scripts/g3-post-enrollment-verify.sh
#
# Verifies exact post-enrollment state without mutating anything:
# NV=27 / persistent=9 exact sets (baseline + anchor/witness +
# writer/delete/storage), storage-parent Name/template/attrs,
# writer/delete Names unchanged (pinned to G2 physical values),
# ledger idle/gen0/debits2 with live anchor/witness == ledger ==
# genesis commitments, authPolicies == independent mirror == TPM
# nvreadpublic, LUKS slots 0/1/2 objects + tokens unchanged vs
# pre-enrollment dump with slot 3 present, enrollment bundle
# integrity (enrollment.json bindings, sealed.pub authPolicy ==
# unseal mirror, sealed object loads under storage parent with
# matching Name), enroll intent complete with no slot-key/temp
# residue, volatile passphrase file absent, loader.conf pin +
# recovery UKI staged hash == build manifest.
# Exit 0 iff G3_POSTENROLL_VERIFIED.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/lib-efivar-db.sh"

OUT_DIR="${OUT_DIR:-/var/lib/omafaze-g3-postverify-$(date +%Y%m%d%H%M%S)}"
ISSUER_DIR="${ISSUER_DIR:-/var/lib/omafaze-disk/issuer}"
APPROVAL_DIR="${G2_APPROVAL_SIGNER_DIR:-/var/lib/omafaze-disk/issuer-approval}"
ESP_DIR="${ESP_DIR:-/boot}"
EXPECTED_LUKS_UUID="${EXPECTED_LUKS_UUID:-2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab}"
EXPECTED_LOADER_CONF_SHA256="${EXPECTED_LOADER_CONF_SHA256:-2e2fd891eea0bc9fc62f4440a153ac79e8486062e1ead39047d700650fa7c9bd}"
EXPECTED_NV_BASELINE_CSV="${EXPECTED_NV_BASELINE_CSV-0x01410001,0x01410002,0x01410003,0x01410005,0x0160c013,0x01800100,0x01810008,0x01820002,0x01820003,0x01880001,0x01880002,0x01880011,0x0197b6f9,0x01c00002,0x01c0000a,0x01c00016,0x01c00100,0x01c00101,0x01c10102,0x01c10104,0x01c10106,0x01c101c0,0x01d10200,0x01d10201,0x01d10202}"
EXPECTED_PERSISTENT_BASELINE_CSV="${EXPECTED_PERSISTENT_BASELINE_CSV-0x81000001,0x81000002,0x81000009,0x81010001,0x81800000,0x81800001}"
# G2 physical signer Names (operator-reported at provisioning).
EXPECTED_WRITER_NAME="${EXPECTED_WRITER_NAME:-dec52cbd9f881e653d0e5a4c8273f2e5ff166c2550179a65240acda1ce6ef6e6}"
EXPECTED_DELETE_NAME="${EXPECTED_DELETE_NAME:-9963342b480966b0fdf06b6cbaa70453b57d3c0ef3b0eebb7522e71af37998bd}"
PROD_ANCHOR_INDEX="0x01500141"; PROD_WITNESS_INDEX="0x01500142"
PROD_WRITER_HANDLE="0x81000141"; PROD_DELETE_HANDLE="0x81000142"
PROD_STORAGE_HANDLE="0x81000143"

mkdir -p -- "$OUT_DIR" && chmod 0700 "$OUT_DIR" || { echo "FAILED: cannot create OUT_DIR" >&2; exit 1; }
mkdir -p -- "$OUT_DIR/raw"
REPORT="$OUT_DIR/postverify-report.txt"
ERRLOG="$OUT_DIR/postverify-stderr.log"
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

say "g3_post_enrollment_verify=1 out_dir=$OUT_DIR"
[[ $EUID -eq 0 ]] || say "NOTE: not running as root; TPM/issuer reads may be incomplete"
for tool in tpm2_getcap tpm2_nvreadpublic tpm2_nvread tpm2_readpublic tpm2_load cryptsetup lsblk python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || block "required tool missing: $tool"
done

# Resolve pre-LUKS + bundle defaults (newest enrollment evidence).
PRE_LUKS_JSON="${PRE_LUKS_JSON:-}"
ENROLLMENT_BUNDLE="${ENROLLMENT_BUNDLE:-}"
if [[ -z $PRE_LUKS_JSON ]]; then
    PRE_LUKS_JSON=$(ls -t /var/lib/omafaze-g3-enroll-*/pre-luks.json 2>/dev/null | head -n1 || true)
fi
if [[ -z $ENROLLMENT_BUNDLE && -n $PRE_LUKS_JSON ]]; then
    ENROLLMENT_BUNDLE="$(dirname -- "$PRE_LUKS_JSON")/enrollment-bundle"
fi
say "pre_luks_json=${PRE_LUKS_JSON:-UNRESOLVED}"
say "enrollment_bundle=${ENROLLMENT_BUNDLE:-UNRESOLVED}"
[[ -s $PRE_LUKS_JSON ]] || block "pre-enrollment LUKS dump unresolved (set PRE_LUKS_JSON)"
[[ -s $ENROLLMENT_BUNDLE/enrollment.json ]] || block "enrollment bundle unresolved (set ENROLLMENT_BUNDLE)"

# ---------- inventories ----------
section "inventories (NV baseline+anchor/witness; persistent baseline+writer/delete/storage)"
nv_raw="$OUT_DIR/raw/tpm2_getcap-handles-nv-index.txt"
pers_raw="$OUT_DIR/raw/tpm2_getcap-handles-persistent.txt"
capture_cmd "tpm2_getcap handles-nv-index" tpm2_getcap handles-nv-index || true
capture_cmd "tpm2_getcap handles-persistent" tpm2_getcap handles-persistent || true
if [[ -s $nv_raw && -s $pers_raw ]]; then
    if ! python3 - "$nv_raw" "$pers_raw" "$EXPECTED_NV_BASELINE_CSV" "$EXPECTED_PERSISTENT_BASELINE_CSV" \
        "$PROD_ANCHOR_INDEX" "$PROD_WITNESS_INDEX" "$PROD_WRITER_HANDLE" "$PROD_DELETE_HANDLE" "$PROD_STORAGE_HANDLE" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-inventory.txt"
import re, sys
def parse(p): return {int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]+", open(p).read())}
def csv(s): return {int(t, 16) for t in s.split(",") if t.strip()}
nv, pers = parse(sys.argv[1]), parse(sys.argv[2])
want_nv = csv(sys.argv[3]) | {int(sys.argv[5], 16), int(sys.argv[6], 16)}
want_pers = csv(sys.argv[4]) | {int(sys.argv[7], 16), int(sys.argv[8], 16), int(sys.argv[9], 16)}
print(f"nv_index_count={len(nv)} persistent_handle_count={len(pers)}")
ok = True
if nv != want_nv:
    print(f"inventory_mismatch nv missing={[hex(v) for v in sorted(want_nv-nv)]} extra={[hex(v) for v in sorted(nv-want_nv)]}"); ok = False
if pers != want_pers:
    print(f"inventory_mismatch persistent missing={[hex(v) for v in sorted(want_pers-pers)]} extra={[hex(v) for v in sorted(pers-want_pers)]}"); ok = False
sys.exit(0 if ok else 1)
PYEOF
    then
        block "inventory exact-set mismatch (see parsed-inventory.txt)"
    else
        say "inventories exact (NV 27 / persistent 9 on Gate 8 host): PASS"
    fi
else
    block "inventory raw evidence missing"
fi

# ---------- ledger / genesis / policies ----------
section "ledger, genesis commitments, authorization policies"
ledger="$ISSUER_DIR/issuer-attempt.json"
intent="$ISSUER_DIR/production-provision-intent.json"
enroll_file="$ISSUER_DIR/issuer-enrollment.json"
for f in "$ledger" "$intent" "$enroll_file"; do
    [[ -s $f ]] || block "issuer artifact missing: $f"
done
anchor_auth=""; witness_auth=""
if [[ -s $ledger && -s $intent && -s $enroll_file ]]; then
    if python3 - "$ledger" "$intent" "$enroll_file" "$script_dir/g2-policy-digests.py" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT" "$OUT_DIR/parsed-ledger.txt"
import hashlib, importlib.util, json, sys
ledger = json.load(open(sys.argv[1]))
intent = json.load(open(sys.argv[2]))
enroll = json.load(open(sys.argv[3]))
spec = importlib.util.spec_from_file_location("pd", sys.argv[4])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
assert ledger.get("state") == "idle" and ledger.get("generation") == 0 and ledger.get("nv_debits") == 2, ledger
assert intent["nv_debits"] == 2 and intent["anchor_genesis_done"] and intent["witness_genesis_done"] and intent["complete"]
def ext0(c): return hashlib.sha256(bytes(32) + bytes(c)).digest()
assert bytes(ledger["anchor"]["value"]) == ext0(intent["anchor_commitment"]), "anchor genesis mismatch"
assert bytes(ledger["witness"]["value"]) == ext0(intent["witness_commitment"]), "witness genesis mismatch"
assert bytes(ledger["enrollment"]) == hashlib.sha256(open(sys.argv[3], "rb").read()).digest(), "enrollment fingerprint mismatch"
aa = m.authorization_policy(enroll["authorities"]["anchor_policy"])
wa = m.authorization_policy(enroll["witness_policy"])
assert bytes(enroll["anchor"]["authorization_policy"]) == aa, "anchor authPolicy != mirror"
assert bytes(enroll["witness"]["authorization_policy"]) == wa, "witness authPolicy != mirror"
print(f"anchor_auth_policy_hex={aa.hex()}")
print(f"witness_auth_policy_hex={wa.hex()}")
print("ledger/genesis/policy verification: PASS")
PYEOF
    then
        anchor_auth=$(grep -oE 'anchor_auth_policy_hex=[0-9a-f]{64}' "$OUT_DIR/parsed-ledger.txt" | cut -d= -f2 || true)
        witness_auth=$(grep -oE 'witness_auth_policy_hex=[0-9a-f]{64}' "$OUT_DIR/parsed-ledger.txt" | cut -d= -f2 || true)
    else
        block "ledger/genesis/policy verification failed (see parsed-ledger.txt)"
    fi
    # live values + authPolicies
    for pair in "anchor:$PROD_ANCHOR_INDEX:$anchor_auth" "witness:$PROD_WITNESS_INDEX:$witness_auth"; do
        IFS=: read -r lbl idx _want_auth <<<"$pair"
        want_val=$(python3 -c "
import json, sys
led = json.load(open(sys.argv[1]))
print(bytes(led[sys.argv[2]]['value']).hex())
" "$ledger" "$lbl" 2>>"$ERRLOG" || true)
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
    nv_listing=$(tpm2_nvreadpublic 2>>"$ERRLOG" || true)
    printf '%s\n' "$nv_listing" >"$OUT_DIR/raw/post-nvreadpublic.txt"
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
        block "authPolicy verification inputs missing"
    fi
fi

# ---------- signer + storage parent Names/templates ----------
section "signer and storage-parent identities"
signer_intent="$ISSUER_DIR/production-signer-intent.json"
if [[ -s $signer_intent ]]; then
    _intent_writer=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(bytes(d['writer_name']).hex() if d.get('writer_name') else '')" "$signer_intent" 2>>"$ERRLOG" || true)
    _intent_delete=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(bytes(d['delete_name']).hex() if d.get('delete_name') else '')" "$signer_intent" 2>>"$ERRLOG" || true)
    if [[ $_intent_writer == "$EXPECTED_WRITER_NAME" && $_intent_delete == "$EXPECTED_DELETE_NAME" ]]; then
        say "signer intent Names match pinned G2 identities: PASS"
    else
        block "signer intent Names differ from pinned G2 identities (writer=$_intent_writer delete=$_intent_delete)"
    fi
else
    block "signer intent missing: $signer_intent"
fi
storage_intent="$ISSUER_DIR/production-storage-intent.json"
check_handle_name() { # $1=label $2=handle $3=want-digest-hex $4=pubfile
    local lbl="$1" handle="$2" want="$3" pubfile="$4" got="" file_digest=""
    if [[ -s $pubfile ]]; then
        file_digest=$(python3 -c "
import hashlib, sys
d = open(sys.argv[1],'rb').read()
body = d[2:] if len(d) >= 2 and int.from_bytes(d[:2],'big') == len(d)-2 else d
print(hashlib.sha256(body).hexdigest())
" "$pubfile" 2>>"$ERRLOG" || true)
    fi
    if rn=$(tpm2_readpublic -c "$handle" 2>>"$ERRLOG"); then
        tok=$(printf '%s' "$rn" | grep -E '^name:' | awk '{print $2}' || true)
        tok_hex="${tok#0x}"; tok_hex=$(printf '%s' "$tok_hex" | tr '[:upper:]' '[:lower:]')
        got="${tok_hex:4}"
        printf '%s\n' "$rn" >"$OUT_DIR/raw/readpublic-$lbl.txt"
    fi
    if [[ -n $want && $want == "$file_digest" && $want == "$got" ]]; then
        say "$lbl Name verified (pinned == stored public == TPM readpublic): $want"
    else
        block "$lbl Name mismatch (pinned=$want file=$file_digest readpublic=$got)"
    fi
}
check_handle_name writer "$PROD_WRITER_HANDLE" "$EXPECTED_WRITER_NAME" "$ISSUER_DIR/writer-public.bin"
check_handle_name delete "$PROD_DELETE_HANDLE" "$EXPECTED_DELETE_NAME" "$ISSUER_DIR/delete-public.bin"
if [[ -s $storage_intent ]]; then
    storage_name_hex=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(bytes(d['name']).hex() if d.get('name') else '')" "$storage_intent" 2>>"$ERRLOG" || true)
    storage_handle_recorded=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('handle',''))" "$storage_intent" 2>>"$ERRLOG" || true)
    [[ $storage_handle_recorded == "$((PROD_STORAGE_HANDLE))" ]] \
        || block "storage intent handle mismatch: $storage_handle_recorded"
    check_handle_name storage "$PROD_STORAGE_HANDLE" "$storage_name_hex" "$ISSUER_DIR/storage-public.bin"
    # template attrs: restricted|decrypt present, sign absent
    if [[ -s $OUT_DIR/raw/readpublic-storage.txt ]]; then
        attrs_line=$(grep -A1 '^attributes:' "$OUT_DIR/raw/readpublic-storage.txt" | grep -E 'value:' || true)
        say "storage attrs: $attrs_line"
        case "$attrs_line" in
            *restricted*decrypt*|*decrypt*restricted*)
                if [[ $attrs_line == *sign* ]]; then
                    block "storage parent attrs contain sign (unexpected for storage template)"
                else
                    say "storage parent template (restricted decrypt, no sign): PASS"
                fi ;;
            *) block "storage parent attrs are not restricted-decrypt (got: $attrs_line)" ;;
        esac
    fi
else
    block "storage intent missing: $storage_intent"
fi

# ---------- LUKS preservation + slot 3 ----------
section "LUKS preservation and slot 3"
row=$(lsblk -nro UUID,NAME,FSTYPE 2>>"$ERRLOG" | awk '$3=="crypto_LUKS"{print; exit}')
luks_uuid=$(printf '%s' "$row" | awk '{print $1}')
luks_part=$(printf '%s' "$row" | awk '{print $2}')
say "luks_uuid=$luks_uuid expected=$EXPECTED_LUKS_UUID"
if [[ $luks_uuid == "$EXPECTED_LUKS_UUID" && -n $luks_part ]]; then
    cryptsetup luksDump --dump-json-metadata "/dev/$luks_part" >"$OUT_DIR/post-luks.json" 2>>"$ERRLOG" \
        || block "post luksDump failed"
    if [[ -s $OUT_DIR/post-luks.json && -s $PRE_LUKS_JSON ]]; then
        if ! python3 - "$PRE_LUKS_JSON" "$OUT_DIR/post-luks.json" <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import json, sys
pre = json.load(open(sys.argv[1])); post = json.load(open(sys.argv[2]))
def norm_toks(d):
    return {int(k): (v.get("type"), sorted(int(x) for x in (v.get("keyslots") or [])))
            for k, v in d.get("tokens", {}).items()}
assert norm_toks(pre) == norm_toks(post), "tokens changed"
pre_ks = {int(k): v for k, v in pre.get("keyslots", {}).items()}
post_ks = {int(k): v for k, v in post.get("keyslots", {}).items()}
assert set(post_ks) == set(pre_ks) | {3}, f"keyslots pre={sorted(pre_ks)} post={sorted(post_ks)}"
for k in pre_ks:
    assert post_ks[k] == pre_ks[k], f"existing keyslot {k} changed"
print("LUKS slots 0/1/2 preserved, slot 3 present, tokens unchanged: PASS")
PYEOF
        then
            block "LUKS preservation check failed (see report)"
        fi
    else
        block "LUKS comparison inputs missing (pre or post dump)"
    fi
else
    block "LUKS UUID mismatch (found=${luks_uuid:-none})"
fi

# ---------- enrollment bundle integrity ----------
section "enrollment bundle integrity"
enroll_intent="$ISSUER_DIR/production-enroll-intent.json"
if [[ -s $enroll_intent ]]; then
    stage_now=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('stage',''))" "$enroll_intent" 2>>"$ERRLOG" || true)
    [[ $stage_now == "complete" ]] || block "enroll intent stage is $stage_now (want complete)"
    say "enroll intent stage=complete"
else
    block "enroll intent missing: $enroll_intent"
fi
if [[ -s $ENROLLMENT_BUNDLE/enrollment.json && -s $ENROLLMENT_BUNDLE/sealed.pub && -s $ENROLLMENT_BUNDLE/sealed.priv && -s $ENROLLMENT_BUNDLE/signer.pub ]]; then
    if ! python3 - "$ENROLLMENT_BUNDLE" "$enroll_file" "$script_dir/g2-policy-digests.py" "$APPROVAL_DIR/approval-signer.pub" \
        <<'PYEOF' 2>>"$ERRLOG" | tee -a "$REPORT"
import hashlib, importlib.util, json, struct, sys
bundle, enroll_path, pd_path, approval_pub_path = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("pd", pd_path)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
emb = json.load(open(f"{bundle}/enrollment.json"))
enroll = json.load(open(enroll_path))
assert emb["nv_index"] == enroll["anchor"]["index"]
assert bytes(emb["nv_auth_policy"]) == bytes(enroll["anchor"]["authorization_policy"])
assert emb["parent_handle"] == 0x81000143, hex(emb["parent_handle"])
assert bytes(emb["policy_ref"]) == m.unseal_policy_ref(), "policy_ref not canonical"
pub = open(approval_pub_path, "rb").read()
digest = hashlib.sha256(pub[2:]).digest()
assert bytes(emb["signer_name"]) == digest, "signer_name != approval pub digest"
assert bytes(emb["signer_name"]) == bytes(enroll["authorities"]["approval_signer"])
assert open(f"{bundle}/signer.pub", "rb").read() == pub, "bundle signer.pub mismatch"
sealed_pub = open(f"{bundle}/sealed.pub", "rb").read()
size = struct.unpack(">H", sealed_pub[:2])[0]
assert size == len(sealed_pub) - 2, "sealed.pub size prefix mismatch"
body = sealed_pub[2:]
attrs = struct.unpack(">I", body[4:8])[0]
assert attrs & (1 << 1) and attrs & (1 << 4), "sealed attrs missing fixedTPM/fixedParent"
assert not attrs & (1 << 18), "sealed attrs must not have sign"
aps = struct.unpack(">H", body[8:10])[0]
authpol = body[10:10 + aps]
expect = m.unseal_policy(digest, m.unseal_policy_ref())
assert authpol == expect, f"sealed authPolicy {authpol.hex()} != mirror {expect.hex()}"
print("enrollment bundle bindings + sealed authPolicy mirror: PASS")
PYEOF
    then
        block "enrollment bundle integrity check failed (see report)"
    fi
    # Sealed object loads under storage parent (read-only Load).
    if tpm2_load -C "$PROD_STORAGE_HANDLE" -u "$ENROLLMENT_BUNDLE/sealed.pub" -r "$ENROLLMENT_BUNDLE/sealed.priv" -c "$OUT_DIR/raw/sealed.ctx" >>"$OUT_DIR/raw/tpm2-load.log" 2>&1; then
        want_sealed_name=$(python3 -c "
import hashlib, sys
d = open(sys.argv[1],'rb').read()
body = d[2:] if len(d)>=2 and int.from_bytes(d[:2],'big')==len(d)-2 else d
print(hashlib.sha256(body).hexdigest())
" "$ENROLLMENT_BUNDLE/sealed.pub")
        got_sealed=$(tpm2_readpublic -c "$OUT_DIR/raw/sealed.ctx" 2>>"$ERRLOG" | grep -E '^name:' | awk '{print $2}' || true)
        got_digest="${got_sealed#0x}"; got_digest=$(printf '%s' "$got_digest" | tr '[:upper:]' '[:lower:]'); got_digest="${got_digest:4}"
        if [[ $got_digest == "$want_sealed_name" ]]; then
            say "sealed object loads under storage parent, Name matches: PASS"
        else
            block "sealed object loaded Name mismatch (got=$got_digest want=$want_sealed_name)"
        fi
        tpm2_flushcontext -t 2>>"$ERRLOG" || true
    else
        block "sealed object FAILED to load under storage parent (see raw/tpm2-load.log)"
    fi
else
    block "enrollment bundle artifacts missing in $ENROLLMENT_BUNDLE"
fi
if [[ -e $ISSUER_DIR/enrollment-slot.key ]]; then
    block "slot key residue present in issuer dir (must be shredded)"
fi
if ls /run/omafaze-recovery.* >/dev/null 2>&1; then
    block "volatile recovery passphrase file residue present in /run"
fi
say "residue checks (slot key / volatile passphrase absent): checked"
if ls "$ISSUER_DIR"/*.tmp* >/dev/null 2>&1; then
    block "pending temporary artifacts in issuer dir"
fi

# ---------- ESP / recovery UKI ----------
section "ESP and recovery UKI"
loader_conf="$ESP_DIR/loader/loader.conf"
if [[ -f $loader_conf ]]; then
    lc=$(sha256sum -- "$loader_conf" | awk '{print $1}')
    [[ $lc == "$EXPECTED_LOADER_CONF_SHA256" ]] || block "loader.conf hash differs from pin"
    say "loader.conf pin verified"
    default_entry=$(awk '$1=="default"{print $2; exit}' "$loader_conf")
    case "$default_entry" in
        *.conf) say "default entry still original Type #1: $default_entry" ;;
        *) block "default entry changed to non-Type1: $default_entry" ;;
    esac
else
    block "loader.conf missing"
fi
for staged in "$ESP_DIR/EFI/Linux/omafaze-calibration.efi" "$ESP_DIR/loader/entries/omafaze-calibration.conf"; do
    [[ ! -e $staged ]] || block "staged calibration artifact present: $staged"
done
rec_file="$ESP_DIR/EFI/Linux/omafaze-recovery.efi"
if [[ -s $rec_file ]]; then
    rec_sha=$(sha256sum -- "$rec_file" | awk '{print $1}')
    say "staged recovery UKI sha256=$rec_sha"
    rec_manifest="${RECOVERY_MANIFEST:-}"
    if [[ -z $rec_manifest ]]; then
        rec_manifest=$(ls -t /var/lib/omafaze-recovery-build*/recovery-manifest.txt 2>/dev/null | head -n1 || true)
    fi
    if [[ -n $rec_manifest && -s $rec_manifest ]]; then
        want_sha=$(grep -E '^file_sha256=' "$rec_manifest" | head -n1 | cut -d= -f2)
        if [[ $rec_sha == "$want_sha" ]]; then
            say "recovery UKI staged hash matches build manifest ($rec_manifest): PASS"
        else
            block "recovery UKI staged hash != manifest (staged=$rec_sha manifest=$want_sha)"
        fi
    else
        block "recovery build manifest unresolved (set RECOVERY_MANIFEST)"
    fi
else
    block "staged recovery UKI missing: $rec_file (stage it before relying on recovery path)"
fi

section "verdict"
if [[ ${#BLOCKERS[@]} -gt 0 ]]; then
    say "G3_POSTENROLL_BLOCKED blockers=${#BLOCKERS[@]}"
    for b in "${BLOCKERS[@]}"; do say "  - $b"; done
    say "report=$REPORT"
    exit 1
fi
say "G3_POSTENROLL_VERIFIED nv=27 persistent=9 ledger=idle/gen0/debits2 slots=0/1/2+3"
say "report=$REPORT"
