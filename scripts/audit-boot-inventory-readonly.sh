#!/usr/bin/env bash
# READ-ONLY /boot/EFI and approval inventory with MUST KEEP vs
# CANDIDATE TO PRUNE classification. NEVER deletes or moves anything.
# Parses loader.conf, issuer-attempt.json, omafaze-qualified-recovery
# and any pre-protected.sha256 when readable; unreadable (root-only)
# sections print SKIP with the reason. Rerun read-only under sudo
# only with explicit operator approval.
set -uo pipefail

STATE=/var/lib/omafaze-disk
LINUX=/boot/EFI/Linux
APPROVAL=/boot/approval
ENTRIES=/boot/loader/entries
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
PROVENANCE="$ROOT/packaging/arch/production/release-provenance.json"
QR_FILE=/var/lib/omarchy/boot/omafaze-qualified-recovery
PP_LINK=/var/lib/omarchy/boot/omafaze-g5-3-gate2-backup-latest
CMDLINE_FILE=/etc/omafaze-disk/cmdline
# Documented qualified recovery UKI (provenance); fallback/qualified-record
# parsing below normally supplies it dynamically.
RECOVERY_MANIFEST_FALLBACK=012891900b7dbec22d79c48c27eb27123229b8880522513c8a2b25ec411c684d
ROLLBACK_MANIFEST_FALLBACK=7a19771203d250ab75df002cad16ccd51295289565682bf0e261b40c43bbaa04

hexlist() { # python ints-list -> hex (best effort)
    python3 -c 'import json,sys
try:
    v=json.load(sys.stdin)
    print("".join(f"{c:02x}" for c in v))
except Exception as e:
    print(f"<unparseable: {e}>")'
}

echo "== loader.conf =="
if [[ -r /boot/loader/loader.conf ]]; then
    cat /boot/loader/loader.conf
    sha256sum /boot/loader/loader.conf
else
    echo "SKIP /boot/loader/loader.conf unreadable"
fi
echo
echo "== issuer ledger (generation/debits/anchor/witness) =="
LEDGER="$STATE/issuer/issuer-attempt.json"
ANCHOR_HEX=""
if [[ -r $LEDGER ]]; then
    python3 - "$LEDGER" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def hx(v):
    return "".join(f"{c:02x}" for c in v) if isinstance(v, list) else str(v)
if d.get("state") == "idle":
    print(f"generation={d.get('generation')} nv_debits={d.get('nv_debits')}")
    print(f"anchor={hx(d['anchor']['value'])}")
    print(f"witness={hx(d['witness']['value'])}")
else:
    print(f"state={d.get('state')} attempt_generation={d.get('attempt',{}).get('generation')} "
          f"attempt_nv_debits={d.get('attempt',{}).get('nv_debits')}")
PY
    ANCHOR_HEX=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("".join(f"{c:02x}" for c in d["anchor"]["value"]))' "$LEDGER" 2>/dev/null || true)
else
    echo "SKIP $LEDGER unreadable"
fi
echo
echo "== qualified recovery record =="
QR_HEXES=""
QR_USED=""
for qr in "$QR_FILE" "$STATE/omafaze-qualified-recovery"; do
    if [[ -r $qr ]]; then
        echo "-- $qr"; cat "$qr"; QR_USED=$qr
        QR_HEXES=$(grep -oE '\b[0-9a-f]{64}\b' "$qr" 2>/dev/null | sort -u | tr '\n' ' ')
        break
    fi
done
[[ -z $QR_USED ]] && echo "SKIP $QR_FILE (and legacy $STATE path) unreadable/absent"
echo
echo "== pre-protected record (if readable) =="
PP_DIR=$(readlink -f "$PP_LINK" 2>/dev/null || true)
PP_FILE="${PP_DIR:+$PP_DIR/pre-protected.sha256}"
if [[ -n $PP_FILE && -r $PP_FILE ]]; then
    echo "-- $PP_FILE (via $PP_LINK)"; head -n 20 "$PP_FILE"
else
    echo "SKIP ${PP_FILE:-$PP_LINK/pre-protected.sha256} unreadable/absent"
    FOUND_PP=$(find "$STATE" -maxdepth 2 -name "*pre-protected*" 2>/dev/null | head -n 3)
    [[ -n $FOUND_PP ]] && for f in $FOUND_PP; do
        [[ -r $f ]] && { echo "-- $f"; head -n 20 "$f"; } || echo "SKIP unreadable: $f"
    done
fi
echo
echo "== MUST KEEP manifests (ledger anchor / fallback / rollback / qualified recovery) =="
declare -A KEEP_SET=()
add_keep() { [[ $1 =~ ^[0-9a-f]{64}$ ]] && KEEP_SET["$1"]=1; }
add_keep "$ANCHOR_HEX"
# Rollback predecessor: 0.1.0-7.1 production UKI embedded in its
# historical provenance entry.
RB_HEX=$(python3 -c '
import json, re, sys
try:
    d = json.load(open(sys.argv[1]))
    emb = d["qualified_release_0_1_0_7_1_historical"]["installed_verification"]["embedded"]
    m = re.search(r"\b[0-9a-f]{64}\b", emb)
    print(m.group(0) if m else "")
except Exception:
    print("")' "$PROVENANCE" 2>/dev/null || true)
[[ $RB_HEX =~ ^[0-9a-f]{64}$ ]] || RB_HEX=$ROLLBACK_MANIFEST_FALLBACK
add_keep "$RB_HEX"
echo "rollback predecessor (0.1.0-7.1): $RB_HEX"
# Fallback recovery UKI from omafaze.fallback= in the production cmdline.
FB_TOKEN=$(grep -o 'omafaze\.fallback=[^ ]*' "$CMDLINE_FILE" 2>/dev/null | head -n 1 | cut -d= -f2- || true)
FB_MANIFEST=""
if [[ $FB_TOKEN =~ ^[0-9a-f]{64}(\.efi)?$ ]]; then
    FB_MANIFEST=${FB_TOKEN%.efi}
elif [[ -n $FB_TOKEN && -r $ENTRIES/$FB_TOKEN ]]; then
    FB_MANIFEST=$(grep -E '^linux[[:space:]]' "$ENTRIES/$FB_TOKEN" 2>/dev/null \
        | grep -oE '[0-9a-f]{64}' | head -n 1 || true)
elif [[ $FB_TOKEN =~ ^omafaze-([0-9a-f]{64})\.efi$ ]]; then
    FB_MANIFEST=${BASH_REMATCH[1]}
fi
if [[ $FB_MANIFEST =~ ^[0-9a-f]{64}$ ]]; then
    add_keep "$FB_MANIFEST"
    echo "fallback recovery UKI: $FB_MANIFEST (from omafaze.fallback=$FB_TOKEN in $CMDLINE_FILE)"
else
    echo "SKIP fallback manifest unresolved (token='${FB_TOKEN:-<unreadable/absent $CMDLINE_FILE>}')"
    add_keep "$RECOVERY_MANIFEST_FALLBACK"
    echo "using documented recovery manifest fallback: $RECOVERY_MANIFEST_FALLBACK"
fi
for h in $QR_HEXES; do add_keep "$h"; done
[[ -n $QR_HEXES ]] && echo "qualified-recovery manifests: $QR_HEXES"
KEEP_RE=""
KEEP_LIST=""
if [[ ${#KEEP_SET[@]} -gt 0 ]]; then
    for m in "${!KEEP_SET[@]}"; do KEEP_RE+="omafaze-${m}\\.efi|"; KEEP_LIST+=" $m"; done
fi
KEEP_RE+="linux-omarchy-c4f909f1|omafaze-recovery\\.efi"
echo "MUST KEEP manifests:${KEEP_LIST:- <none resolved>}"
echo
echo "== $LINUX inventory =="
total_prune=0
if [[ -d $LINUX ]]; then
    for f in "$LINUX"/*; do
        [[ -f $f ]] || continue
        size=$(stat -c %s -- "$f" 2>/dev/null || echo "?")
        if [[ -n $KEEP_RE && $(basename -- "$f") =~ $KEEP_RE ]]; then
            cls="MUST KEEP (ledger anchor/fallback/rollback/qualified-recovery)"
        elif [[ $(basename -- "$f") =~ ^omafaze-[0-9a-f]{64}\.efi$ ]]; then
            cls="CANDIDATE TO PRUNE (superseded production UKI; verify not loader default/recovery first)"
            [[ $size =~ ^[0-9]+$ ]] && total_prune=$((total_prune + size))
        else
            cls="REVIEW (not matched above)"
        fi
        printf '%10s  %s  %s\n' "$size" "$cls" "$f"
    done
    echo "estimated reclaimable from CANDIDATE TO PRUNE class: $total_prune bytes (NOT deleted)"
else
    echo "SKIP $LINUX unreadable"
fi
echo
echo "== $APPROVAL bundles =="
if [[ -d $APPROVAL ]]; then
    ls -1 "$APPROVAL" 2>/dev/null | head -n 40
    echo "count: $(ls -1 "$APPROVAL" 2>/dev/null | wc -l)"
    echo "Classified by the operator: MUST KEEP = bundle whose manifest matches"
    echo "the ledger anchor / loader-default UKI; CANDIDATE TO PRUNE = the rest,"
    echo "only after the boot-inventory cross-check above. This script deletes nothing."
else
    echo "SKIP $APPROVAL unreadable"
fi
echo
echo "NOTE: classification is advisory. loader.conf default, the qualified"
echo "recovery record, and the ledger anchor always win over name patterns;"
echo "re-verify by hash before any approved pruning."
