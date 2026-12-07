#!/usr/bin/env bash
# Trial policy digest checks. No NV definitions or host TPM access.
set -euo pipefail
umask 077

if [[ $EUID == 0 ]]; then
    echo "Run this script as an unprivileged user." >&2
    exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/omafaze-tuple.XXXXXXXX")
cd "$work"
mkdir state
export TPM2TOOLS_TCTI="swtpm:path=$work/tpm.sock"
trap 'if [[ -S $work/tpm.sock.ctrl ]]; then swtpm_ioctl --unix "$work/tpm.sock.ctrl" -s; fi' EXIT
swtpm socket --tpm2 --tpmstate "dir=$work/state" \
    --server "type=unixio,path=$work/tpm.sock" \
    --ctrl "type=unixio,path=$work/tpm.sock.ctrl" \
    --flags not-need-init,startup-clear --daemon

python3 - <<'PY'
from pathlib import Path

for name, first in [("old", 1), ("candidate", 11)]:
    Path(f"{name}.pcr").write_bytes(b"".join(bytes([v]) * 32 for v in range(first, first + 4)))
Path("zero.pcr").write_bytes(bytes(128))
Path("left.pcr").write_bytes(bytes(64) + bytes([1]) * 64)
Path("right.pcr").write_bytes(bytes([1]) * 64 + bytes(64))
Path("signer.name").write_bytes(bytes.fromhex("000b" + "44" * 32))
Path("policy.ref").write_bytes(bytes.fromhex("55" * 32))
for name, digest in [
    ("old", "aaa4972f961082cbe13f52c1bdbf4aea12d3cfe2aef93f6329e57547e935e38c"),
    ("candidate", "12ee26f48dd66cd6ab38af6f1f11c83d09fbaddd43955c4503d6437df65181db"),
    ("or", "fd5246776be8e65c27f6c31a21b5148b162c9cb0e7cd8a9fb20a5752ff3bf3d0"),
    ("unseal", "882b175d6d331531c57485eaac14a398aa4bf9c965fe639d481c02b4d2e71653"),
]:
    Path(f"{name}.expected").write_bytes(bytes.fromhex(digest))
PY

for name in old candidate; do
    tpm2_startauthsession -S session.ctx
    tpm2_policypcr -S session.ctx -l sha256:4,7,11,12 -f "$name.pcr" -L "$name.digest"
    cmp "$name.expected" "$name.digest"
    tpm2_flushcontext session.ctx
done
tpm2_startauthsession -S session.ctx
tpm2_policyor -S session.ctx -l sha256:old.digest,candidate.digest -L or.digest
cmp or.expected or.digest
tpm2_policyauthorize -S session.ctx -n signer.name -q policy.ref -L authorize.digest
tpm2_policycommandcode -S session.ctx TPM2_CC_Unseal -L unseal.digest
cmp unseal.expected unseal.digest
tpm2_flushcontext session.ctx

# Start with unchanged simulator PCRs. They match the all-zero tuple and are
# also a mixed combination of the two left/right tuples that each change half.
for name in zero left right; do
    tpm2_startauthsession -S session.ctx
    tpm2_policypcr -S session.ctx -l sha256:4,7,11,12 -f "$name.pcr" -L "$name.digest"
    tpm2_flushcontext session.ctx
done
tpm2_startauthsession --policy-session -S session.ctx
tpm2_policypcr -S session.ctx -l sha256:4,7,11,12 -L live.digest
cmp zero.digest live.digest
if tpm2_policyor -S session.ctx -l sha256:left.digest,right.digest >mixed.log 2>&1; then
    echo "Unexpected TPM authorization of a mixed tuple" >&2
    exit 1
fi
# TPM_RC_VALUE on the first parameter: no branch matched.
grep -qi '0x000001c4' mixed.log
# Verify the known-good OR in the same session after the rejection.
tpm2_policyor -S session.ctx -l sha256:zero.digest,candidate.digest
tpm2_flushcontext session.ctx
printf 'PASS: swtpm transcript vectors and mixed tuple rejection. Fixture: %s\n' "$work"
