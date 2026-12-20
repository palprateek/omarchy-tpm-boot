#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."

shell_sources=$(git ls-files '*.sh' '*.install' ':(glob)**/PKGBUILD' \
    integrations/omarchy/omafaze-omarchy-sync \
    integrations/omarchy/omarchy-boot-sync-defer \
    integrations/omarchy/mkinitcpio-hook-omafaze-disk \
    integrations/omarchy/mkinitcpio-install-omafaze-disk)
while IFS= read -r script; do
    bash -n -- "$script"
done <<<"$shell_sources"

python3 - <<'PY'
from pathlib import Path
import subprocess

sources = subprocess.check_output(["git", "ls-files", "-z", "*.py"]).split(b"\0")
for source in filter(None, sources):
    path = Path(source.decode())
    compile(path.read_bytes(), str(path), "exec")
PY
