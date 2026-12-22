#!/usr/bin/env bash
# READ-ONLY audit of the secondary linux 7.3.6-arch1-2 kernel disposition.
# Prints package ownership, boot-entry references, signature-chain and
# initramfs-closure observations, and Snapper references. Never writes,
# deletes, resigns, or installs anything. Sections needing root that are
# unreadable unprivileged print SKIP with the exact reason; rerun the
# read-only sections under sudo only if the operator approves.
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VALIDATOR="$ROOT/integrations/omarchy/validate-initramfs.py"
IMAGES=/var/lib/omarchy/boot/images

echo "== packages (pacman -Q) =="
pacman -Q linux linux-omarchy 2>&1 || true
echo
echo "== module trees present =="
ls /usr/lib/modules 2>/dev/null || echo "SKIP module listing unreadable"
echo
echo "== ownership of secondary kernel artifacts (pacman -Qo) =="
for f in /usr/lib/modules/7.3.6-arch1-2/vmlinuz; do
    if [[ -e $f ]]; then pacman -Qo "$f" 2>&1 || echo "  (unowned): $f"; else echo "  absent: $f"; fi
done
echo
echo "== boot entries referencing secondary kernels =="
if [[ -d /boot/loader/entries ]]; then
    grep -l "423ce504a39a\|8eb86abd3695\|7\.3\.6-arch1-2" /boot/loader/entries/*.conf 2>/dev/null \
        || echo "  none found"
    grep -H "linux\|initrd" /boot/loader/entries/*423ce504a39a* /boot/loader/entries/*8eb86abd3695* 2>/dev/null || true
else
    echo "SKIP /boot/loader/entries unreadable (rerun read-only under sudo if approved)"
fi
echo
echo "== kernel config (CONFIG_VT_CONSOLE etc.) =="
for cfg in /boot/config-7.3.6-arch1-2 /usr/lib/modules/7.3.6-arch1-2/config; do
    if [[ -r $cfg ]]; then grep -E "CONFIG_VT_CONSOLE|CONFIG_FAT_FS|CONFIG_VFAT_FS" "$cfg" || echo "  (no matches in $cfg)";
    else echo "SKIP unreadable/absent: $cfg"; fi
done
echo
echo "== $IMAGES inventory + manifests (read-only) =="
if [[ -d $IMAGES ]]; then
    shopt -s nullglob
    for entry in "$IMAGES"/*; do
        echo "-- $entry"
        if [[ -d $entry ]]; then
            if [[ -r $entry/manifest ]]; then
                echo "manifest:"; cat "$entry/manifest"
                manifest_text=$(cat "$entry/manifest")
            else
                echo "manifest: <none readable at $entry/manifest>"
                manifest_text=""
            fi
            ls "$entry" 2>/dev/null || echo "SKIP listing unreadable: $entry"
            # Native validation for secondary-kernel images (read-only):
            # archive = initrd/initramfs file in the entry; kver from
            # manifest/name; cmdline from entry cmdline file or manifest.
            if [[ "$entry $manifest_text" =~ 423ce504a39a|8eb86abd3695|7\.3\.6-arch1-2 ]]; then
                archive=$(ls "$entry"/*initrd* "$entry"/*initramfs* 2>/dev/null | head -n 1)
                kver=$(printf '%s %s' "$entry" "$manifest_text" | grep -oE '7\.3\.[0-9]+[A-Za-z0-9._-]*' | head -n 1 || true)
                [[ -z $kver && -d /usr/lib/modules/7.3.6-arch1-2 ]] && kver=7.3.6-arch1-2
                cmdline=""
                [[ -r $entry/cmdline ]] && cmdline=$(cat "$entry/cmdline")
                if [[ -r $archive && -n $kver && -n $cmdline && -r $VALIDATOR ]]; then
                    echo "validate-initramfs.py native --archive $archive --kver $kver --cmdline <entry cmdline>"
                    python3 "$VALIDATOR" native --archive "$archive" --kver "$kver" --cmdline "$cmdline" 2>&1 \
                        | head -n 5
                    echo "validate rc=${PIPESTATUS[0]} (closure result is evidence, not a mutation)"
                else
                    echo "SKIP validate: archive='${archive:-<none>}' kver='${kver:-<none>}' cmdline=${cmdline:+present}${cmdline:-absent} validator=$([[ -r $VALIDATOR ]] && echo present || echo missing)"
                fi
                if command -v lsinitcpio >/dev/null && [[ -n ${archive:-} && -r $archive ]]; then
                    lsinitcpio -l "$archive" 2>/dev/null | grep -iE "fat|vfat|nls_" \
                        || echo "  NO fat/vfat/nls modules listed in $archive"
                fi
            fi
        elif [[ -f $entry ]]; then
            echo "manifest/file: $entry"
        fi
    done
    shopt -u nullglob
else
    echo "SKIP $IMAGES unreadable (rerun read-only under sudo if approved)"
fi
echo
echo "== signature chains (sbverify --list on UKI-class images; read-only) =="
if command -v sbverify >/dev/null && [[ -d $IMAGES ]]; then
    shopt -s nullglob
    found=0
    for img in "$IMAGES"/*/*.efi "$IMAGES"/*.efi; do
        [[ -r $img ]] || continue
        found=1
        echo "-- $img"; sbverify --list "$img" 2>&1 | head -n 8
    done
    shopt -u nullglob
    [[ $found == 0 ]] && echo "SKIP no readable .efi images under $IMAGES"
else
    echo "SKIP sbverify unavailable or $IMAGES unreadable"
fi
echo
echo "== Snapper references =="
grep -rn "423ce504a39a\|8eb86abd3695\|7\.3\.6-arch1-2" /etc/snapper/configs/ 2>/dev/null \
    || echo "  none readable/found (SKIP unreadable configs if root-only)"
echo
cat <<'EOF'
DECISION CRITERIA (operator decision; this script decides nothing):
- REMOVE candidate: kernel/initrd unreferenced by any boot entry and
  Snapper config, signature chain invalid/absent, and initramfs lacks
  FAT/VFAT closure needed for ESP access in a recovery boot.
- ISOLATE: referenced by an entry but not qualified (e.g. missing
  closure): rename/disable the entry explicitly, keep artifacts,
  document why; never leave a bootable-but-unqualified path implicit.
- RESIGN/REPLACE: only with a rebuilt Qualified Type #1-style entry
  (private production profile + validate-initramfs.py closure +
  verified signature), as its own approved maintenance window.
EOF
