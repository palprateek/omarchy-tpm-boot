#!/usr/bin/env bash
# Check that a tested native Type #1 entry and its bytes are still published.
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

current=$(readlink -e "$store/current/linux-omarchy") || fail "cannot resolve current store image"
[[ "$current" == "$expected_store" ]] || fail "current store image is ${current##*/}; expected $image"
awk -F '\t' -v entry="$entry" '$1 == "omarchy" && $2 == entry { found++ }
    END { exit (found != 1) }' "$store/entries" || fail "native entry inventory does not select $entry"

conf="/boot/loader/entries/$entry"
awk -v dir="$relative_dir" '
    $1 == "linux" { kernels++; kernel = $2 }
    $1 == "initrd" { initrds++; initrd = $2 }
    END { exit !(kernels == 1 && kernel == dir "/vmlinuz" &&
                 initrds == 1 && initrd == dir "/initramfs.img") }
' "$conf" || fail "ESP entry absent, unreadable, or points to different files"

for directory in "$expected_store" "/boot$relative_dir"; do
    printf '%s  %s/vmlinuz\n%s  %s/initramfs.img\n' "$2" "$directory" "$3" "$directory" |
        sha256sum --check --status || fail "kernel or initramfs hash check failed in $directory"
done

echo "TYPE1_PUBLICATION_MATCH $entry"
