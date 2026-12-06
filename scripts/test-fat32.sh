#!/usr/bin/env bash

set -euo pipefail
umask 077

if [[ "$EUID" -eq 0 ]]; then
    echo "Run this script as a normal user, not root."
    exit 1
fi

project="$(pwd -P)"
uid="$(id -u)"
gid="$(id -g)"

work="$(mktemp -d)"
image="$work/fat32-test.img"
mnt="$work/mount"
loop=""

cleanup() {
    if mountpoint -q "$mnt"; then
        sudo umount "$mnt" || return 1
    fi

    if [[ -n "$loop" ]]; then
        sudo losetup -d "$loop" || return 1
    fi

    rm -rf -- "$work"
}

trap cleanup EXIT

echo "=== Build Rust test binaries ==="

cargo test --locked --features fault-injection \
    --test crash_recovery --test storage \
    --no-run --message-format=json \
    > "$work/build.json"

get_binary() {
    python3 - "$work/build.json" "$1" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    for line in f:
        obj = json.loads(line)

        if (
            obj.get("reason") == "compiler-artifact"
            and obj.get("target", {}).get("name") == sys.argv[2]
            and obj.get("executable")
        ):
            print(obj["executable"])
            break
    else:
        sys.exit("Test binary not found")
PY
}

crash_binary="$(get_binary crash_recovery)"
storage_binary="$(get_binary storage)"

[[ -x "$crash_binary" ]]
[[ -x "$storage_binary" ]]

echo
echo "=== Create disposable FAT32 filesystem ==="

sudo -v

mkdir "$mnt"
truncate -s 128M "$image"

loop="$(sudo losetup --find --show "$image")"

[[ "$loop" =~ ^/dev/loop[0-9]+$ ]]

backing="$(sudo losetup \
    --noheadings --output BACK-FILE "$loop")"

[[ "$backing" == "$image" ]]

sudo mkfs.fat -F 32 -n OMAFAZETEST "$loop"

sudo mount -t vfat \
    -o "rw,nosuid,nodev,noexec,uid=$uid,gid=$gid,umask=0077" \
    "$loop" "$mnt"

[[ "$(findmnt -n -o FSTYPE --target "$mnt")" == "vfat" ]]
[[ "$(findmnt -n -o SOURCE --target "$mnt")" == "$loop" ]]

echo "PASS: Disposable FAT32 filesystem mounted."
echo "Test UID: $(id -u)"
echo "Loop device: $loop"

export TMPDIR="$mnt"

cd "$project"

echo
echo "=== FAT32 storage tests ==="

"$storage_binary" \
    --skip symlink_destination_rejected \
    --skip hardlink_destination_rejected \
    --skip symlink_lock_rejected \
    --skip orphan_recovery_rejects_symlink \
    --skip orphan_recovery_rejects_hardlink \
    --nocapture

echo
echo "=== FAT32 SIGKILL recovery ==="

"$crash_binary" \
    --exact sigkill_publication_recovery \
    --nocapture

echo
echo "=== FAT32 filesystem consistency ==="

sync
sudo umount "$mnt"

sudo fsck.fat -n "$loop"

echo
echo "PASS: FAT32 storage tests completed."
echo "PASS: FAT32 crash recovery completed."
echo "PASS: Filesystem consistency verified."
