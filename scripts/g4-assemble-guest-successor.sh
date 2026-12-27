#!/usr/bin/env bash
# Assemble an OVMF successor from a real enrolled guest boot. No ESP,
# loader, TPM or LUKS writes; Rust validates the signed bundle before use.
set -euo pipefail
umask 077

[[ $# == 2 && $EUID == 0 && $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]] || {
    echo "Usage in disposable QEMU as root: $0 <guest approval PEM> <new work directory>" >&2
    exit 2
}
pacman -Q omafaze-disk-guest-integration >/dev/null
signer=$(realpath -- "$1")
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mkdir -- "$2"
cd -- "$2"
state=/var/lib/omafaze-disk
issuer=$state/issuer
pending=$state/pending-candidate
loader=/boot/EFI/systemd/systemd-bootx64.efi
event_log=/sys/kernel/security/tpm0/binary_bios_measurements
entry=$(python3 - /sys/firmware/efi/efivars <<'PYEFI'
import os, stat, sys
efivars_dir = sys.argv[1]
target_guid = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
prefix = "LoaderEntrySelected-"
values = []
for e in os.scandir(efivars_dir):
    if not e.name.startswith(prefix):
        continue
    if e.name[len(prefix):].lower() != target_guid:
        continue
    fd = os.open(e.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 512:
            sys.exit(f"LoaderEntrySelected is not a bounded regular file: {e.path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(513)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) <= 6 or len(raw) > 512 or (len(raw) - 4) % 2 != 0:
        sys.exit(f"LoaderEntrySelected has invalid length: {e.path}")
    decoded = raw[4:].decode("utf-16-le", errors="strict")
    if "\x00" in decoded:
        decoded, _, tail = decoded.partition("\x00")
        if tail.strip("\x00"):
            sys.exit("LoaderEntrySelected contains trailing data after NUL terminator")
    if not decoded or decoded != decoded.strip():
        sys.exit("LoaderEntrySelected is empty or has surrounding whitespace")
    values.append(decoded)
if not values:
    sys.exit("LoaderEntrySelected missing under systemd loader GUID")
if any(v != values[0] for v in values[1:]):
    sys.exit("Ambiguous LoaderEntrySelected: case-variant copies disagree")
print(values[0], end="")
PYEFI
) || { echo "Failed to read validated LoaderEntrySelected" >&2; exit 1; }
[[ $entry =~ ^omafaze-[0-9a-f]{64}\.efi$ ]] || { echo "Expected an enrolled predecessor" >&2; exit 1; }
previous=/boot/EFI/Linux/$entry
[[ $(sha256sum "$previous" | cut -d' ' -f1) == "${entry:8:64}" ]]
sbverify --cert /var/lib/omarchy/boot/keys/db.crt "$pending/candidate.efi"
cp "$pending/candidate.efi" "$pending/prospective-tuple.json" .
cp "$previous" target-current.efi
cp "$loader" target-loader.efi
cp "$event_log" target-event-log.bin
cp "$issuer/writer-public.bin" writer-signer.pub
cp "$issuer/approval-signer.pub" .
cp "$state"/keys/{PK.esl,KEK.esl,db.esl} .
printf '{"schema_version":1,"profile":"ovmf-systemd-stub-v1"}\n' >target-baseline.json
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
objcopy --dump-section ".initrd=$scratch/initrd" candidate.efi "$scratch/pe-copy"
mkdir "$scratch/root"
(cd "$scratch/root" && lsinitcpio -x "$scratch/initrd") >/dev/null
cmp "$scratch/root/usr/bin/omafaze-disk" /usr/bin/omafaze-disk
for name in enrollment.json signer.pub sealed.pub sealed.priv; do
    cmp "$scratch/root/etc/omafaze-disk/enrollment/$name" "$state/enrollment/$name"
done
measurement=/usr/share/omafaze-g4/measurement-input
if [[ -f $measurement ]]; then
    cmp "$scratch/root$measurement" "$measurement"
    sha256sum "$measurement"
fi
printf 'Embedded disk executable matches: '
sha256sum /usr/bin/omafaze-disk
esls=(--pk-esl PK.esl --kek-esl KEK.esl --db-esl db.esl --authority-esl db.esl)
previous_args=() candidate_args=() credentials=()
if jq -e '.migration != null' prospective-tuple.json >/dev/null; then
    cp "$pending"/target-dbx{.esl,-predecessor.esl,-update.bin,-recovery.efi} .
    cp target-dbx.esl dbx.esl
    previous_args=(--dbx-esl target-dbx-predecessor.esl)
    candidate_args=(--predecessor-dbx-esl target-dbx-predecessor.esl
                    --dbx-update-blob target-dbx-update.bin)
    if [[ -d /boot/loader/credentials ]]; then
        credentials=(--credentials-dir /boot/loader/credentials)
    fi
    if [[ -f $pending/target-credentials.bin ]]; then
        cp "$pending/target-credentials.bin" .
    fi
elif [[ -f $state/keys/dbx.esl ]]; then
    cp "$state/keys/dbx.esl" .
    previous_args=(--dbx-esl dbx.esl)
    candidate_args=("${previous_args[@]}")
fi
/usr/bin/omafaze-disk prospective-tuple --profile ovmf-systemd-stub-v1 \
    --uki candidate.efi --loader target-loader.efi --event-log target-event-log.bin \
    --current-uki target-current.efi "${esls[@]}" "${candidate_args[@]}" \
    "${credentials[@]}" >verified-tuple.json
cmp prospective-tuple.json verified-tuple.json
/usr/bin/omafaze-disk prospective-tuple --profile ovmf-systemd-stub-v1 \
    --uki target-current.efi --loader target-loader.efi "${esls[@]}" \
    "${previous_args[@]}" "${credentials[@]}" >predecessor-tuple.json

python3 - "$issuer" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

issuer = Path(sys.argv[1])
enrollment = json.loads((issuer / "issuer-enrollment.json").read_text())
ledger = json.loads((issuer / "issuer-attempt.json").read_text())
handoff = json.loads(Path("/run/omafaze-disk/boot/handoff.json").read_text())
boot = bytes.fromhex(Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", ""))
ref = hashlib.sha256(b"omafaze-disk/disposable/unseal-policy/v1").digest()
assert bytes(enrollment["authorities"]["unseal_policy_ref"]) == ref
assert bytes(handoff["boot_id"]) == boot
assert ledger["state"] == "idle" and ledger["nv_debits"] >= 2 + 2 * ledger["generation"]
for kind in ("anchor", "witness"):
    index = f"0x{enrollment[kind]['index']:08x}"
    assert subprocess.check_output(["tpm2_nvread", "-C", index, index]) == bytes(ledger[kind]["value"])
assert handoff["unlock_anchor"] == ledger["anchor"]
assert handoff["unlock_tuple"] == json.loads(Path("predecessor-tuple.json").read_text())["tuple"]
index = f"0x{enrollment['anchor']['index']:08x}"
public = subprocess.check_output(["tpm2_nvreadpublic", index], text=True)
anchor_name = re.search(r"^\s+name:\s*([0-9a-fA-F]{68})\s*$", public, re.M).group(1)
assert bytes.fromhex(anchor_name)[2:] == bytes(ledger["anchor"]["name"])
Path("anchor-name").write_text(anchor_name)
Path("anchor-index").write_text(index)
Path("anchor-auth-policy").write_text(bytes(enrollment["anchor"]["authorization_policy"]).hex())
Path("live-anchor.bin").write_bytes(bytes(ledger["anchor"]["value"]))
Path("boot-id.bin").write_bytes(boot)
Path("handoff.json").write_text(json.dumps(handoff))
Path("prod-template.json").write_text(json.dumps({"authorities": enrollment["authorities"]}))
print(f"Candidate prediction matched; measured predecessor and live issuer state verified at generation {ledger['generation']}")
PY

python3 "$scripts/g2-approval-signer.py" verify --pem "$signer" --pub approval-signer.pub
python3 "$scripts/native-production-bundle.py" rollout --work-dir . --bundle-dir bundle \
    --anchor-name "$(cat anchor-name)" --anchor-index "$(cat anchor-index)" \
    --nv-auth-policy "$(cat anchor-auth-policy)" --signer-pem "$signer"
/usr/bin/omafaze-coordinator validate-bundle --bundle-dir bundle --live-check
