#!/usr/bin/env bash
# READ-ONLY audit of the secondary linux 7.3.6-arch1-2 kernel disposition.
# Prints package ownership, boot-entry references, signature-chain and
# initramfs-closure observations, and Snapper references. Never writes,
# deletes, resigns, or installs anything. Sections needing root that are
# unreadable unprivileged print SKIP with the exact reason; rerun the
# read-only sections under sudo only if the operator approves.
set -uo pipefail

echo "== packages (pacman -Q) =="
pacman -Q linux linux-omarchy 2>&1 || true
echo
echo "== module trees present =="
ls /usr/lib/modules 2>/dev/null || echo "SKIP module listing unreadable"
echo
echo "== ownership of secondary kernel artifacts (pacman -Qo) =="
for f in /usr/lib/modules/7.3.6-arch1-2/vmlinuz \
         /boot/initramfs-linux-423ce504a39a.img \
         /boot/initramfs-linux-8eb86abd3695.img; do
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
echo "== signature chains (sbverify --list; read-only) =="
if command -v sbverify >/dev/null; then
    for img in /boot/EFI/Linux/linux-423ce504a39a.efi /boot/EFI/Linux/linux-8eb86abd3695.efi; do
        [[ -r $img ]] && { echo "-- $img"; sbverify --list "$img" 2>&1 | head -n 8; } \
            || echo "SKIP unreadable/absent: $img"
    done
else
    echo "SKIP sbverify not installed"
fi
echo
echo "== initramfs FAT/VFAT closure (lsinitcpio; read-only) =="
if command -v lsinitcpio >/dev/null; then
    for img in /boot/initramfs-linux-423ce504a39a.img /boot/initramfs-linux-8eb86abd3695.img; do
        if [[ -r $img ]]; then
            echo "-- $img"
            lsinitcpio -l "$img" 2>/dev/null | grep -iE "fat|vfat|nls_" || echo "  NO fat/vfat/nls modules listed"
        else echo "SKIP unreadable/absent: $img"; fi
    done
else
    echo "SKIP lsinitcpio not installed"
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
