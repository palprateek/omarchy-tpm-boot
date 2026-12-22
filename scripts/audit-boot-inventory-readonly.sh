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
if [[ -r $STATE/omafaze-qualified-recovery ]]; then
    cat "$STATE/omafaze-qualified-recovery"
else
    echo "SKIP $STATE/omafaze-qualified-recovery unreadable/absent"
fi
echo
echo "== pre-protected record (if readable) =="
FOUND_PP=$(find "$STATE" -maxdepth 2 -name "*pre-protected*" 2>/dev/null | head -n 3)
if [[ -n $FOUND_PP ]]; then
    for f in $FOUND_PP; do [[ -r $f ]] && { echo "-- $f"; head -n 20 "$f"; } || echo "SKIP unreadable: $f"; done
else
    echo "SKIP none found/readable under $STATE"
fi
echo
echo "== $LINUX inventory =="
KEEP_RE=""
[[ -n $ANCHOR_HEX ]] && KEEP_RE="omafaze-${ANCHOR_HEX}\\.efi|omafaze-fc59a782|omafaze-01289190|linux-omarchy-c4f909f1|omafaze-recovery\\.efi"
total_prune=0
if [[ -d $LINUX ]]; then
    for f in "$LINUX"/*; do
        [[ -f $f ]] || continue
        size=$(stat -c %s -- "$f" 2>/dev/null || echo "?")
        if [[ -n $KEEP_RE && $(basename -- "$f") =~ $KEEP_RE ]]; then
            cls="MUST KEEP"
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
