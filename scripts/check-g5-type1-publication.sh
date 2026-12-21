#!/usr/bin/env bash
# Check that a tested native Type #1 entry and its bytes are still published,
# or are retained as the last-qualified recovery entry after native retention
# moved the current pointer to a successor.
set -euo pipefail

fail() { printf 'TYPE1_PUBLICATION_MISMATCH: %s\n' "$*" >&2; exit 1; }

if [[ $# -ne 3 ||
      ! $2 =~ ^[0-9a-f]{64}$ || ! $3 =~ ^[0-9a-f]{64}$ ||
      ! $1 =~ ^(omarchy-[[:xdigit:]]+-)(linux-omarchy-[[:xdigit:]]+)\.conf$ ]]; then
    echo "Usage: bash $0 ENTRY.conf KERNEL_SHA256 INITRAMFS_SHA256" >&2
    exit 2
fi

entry=$1
namespace=${BASH_REMATCH[1]%-}
image=${BASH_REMATCH[2]}
store=/var/lib/omarchy/boot
expected_store="$store/images/$image"
relative_dir="/$namespace/$image"

conf="/boot/loader/entries/$entry"
awk -v dir="$relative_dir" '
    $1 == "linux" { kernels++; kernel = $2 }
    $1 == "initrd" { initrds++; initrd = $2 }
    END { exit !(kernels == 1 && kernel == dir "/vmlinuz" &&
                 initrds == 1 && initrd == dir "/initramfs.img") }
' "$conf" || fail "ESP entry absent, unreadable, or points to different files"

for directory in "$expected_store" "/boot$relative_dir"; do
    [[ -d $directory ]] || fail "expected image directory missing: $directory"
    printf '%s  %s/vmlinuz\n%s  %s/initramfs.img\n' "$2" "$directory" "$3" "$directory" |
        sha256sum --check --status || fail "kernel or initramfs hash check failed in $directory"
done

current=$(readlink -e "$store/current/linux-omarchy" 2>/dev/null || true)
inventory=0
if [[ -f $store/entries ]] && awk -F '\t' -v entry="$entry" '$1 == "omarchy" && $2 == entry { found++ } END { exit (found != 1) }' "$store/entries"; then
    inventory=1
fi
if [[ $current == "$expected_store" && $inventory -eq 1 ]]; then
    echo "TYPE1_PUBLICATION_MATCH $entry"
    exit 0
fi

record="$store/omafaze-qualified-recovery"
if [[ -f $record && ! -L $record ]]; then
    rec_entry="" rec_image="" rec_kernel="" rec_initramfs=""
    while IFS= read -r line || [[ -n $line ]]; do
        case $line in
            ENTRY=*) rec_entry=${line#*=} ;;
            IMAGE=*) rec_image=${line#*=} ;;
            KERNEL_SHA256=*) rec_kernel=${line#*=} ;;
            INITRAMFS_SHA256=*) rec_initramfs=${line#*=} ;;
        esac
    done <"$record"
    if [[ $rec_entry == "$entry" && $rec_image == "$image" &&
          $rec_kernel == "$2" && $rec_initramfs == "$3" ]]; then
        echo "TYPE1_PUBLICATION_RETAINED_QUALIFIED $entry"
        exit 0
    fi
fi
fail "current store image is ${current##*/}; expected $image or a matching retained qualified record"
