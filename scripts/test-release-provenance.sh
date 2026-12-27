#!/usr/bin/env bash
# Regression tests for scripts/resolve-release-pin.py and the canonical
# qualified-release provenance entry (0.1.0-8.17, clean-source audit
# remediation build from db04f55; physically proof-booted on 7.3.11-1-omarchy;
# AUD-03 CLOSED; 0.1.0-8.16 preserved verbatim as historical).
# Fixture manifests and archives only; no physical state is touched.
set -uo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/prov-test.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
FAIL=0
t() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAIL=1; fi; }
R="$ROOT/scripts/resolve-release-pin.py"
M="$ROOT/packaging/arch/production/release-provenance.json"
DISK=3957f4e88c6fe86b32d3d41b6931873e707636dac60e17487f36a0f9f23563e1
PKG=ca410b266f58ba271cf2a64ac6e467d5f951ea739648d5315edb7468dcafeccb

out=$(python3 "$R" --manifest "$M"); rc=$?
t "qualified archive pin resolves (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$DISK"

ARCHIVE_DIR="$HOME/.local/state/m6-candidate-0.1.0-8.17"
ARCHIVE_PKG="$ARCHIVE_DIR/omafaze-disk-integration-0.1.0-8.17-x86_64.pkg.tar.zst"
if [[ -f "$ARCHIVE_PKG" ]]; then
    out=$(python3 "$R" --manifest "$M" --env-pin "$DISK" --actual-sha256 "$DISK" \
          --archive-dir "$ARCHIVE_DIR"); rc=$?
    t "correct archive+executable+equal explicit pin accepted (rc=$rc)" test "$rc" -eq 0 -a "$out" = "$DISK"
else
    echo "SKIP correct archive+executable+equal explicit pin (local archive absent)"
fi

if python3 "$R" --manifest "$M" --actual-sha256 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "incorrect executable rejected (rc=$rc)" test "$rc" -ne 0

if [[ -f "$ARCHIVE_PKG" ]]; then
    mkdir -p "$TMP/arch"
    cp "$ARCHIVE_PKG" "$TMP/arch/"
    printf 'x' >> "$TMP/arch/omafaze-disk-integration-0.1.0-8.17-x86_64.pkg.tar.zst"
    if python3 "$R" --manifest "$M" --archive-dir "$TMP/arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
    t "incorrect archive rejected (rc=$rc)" test "$rc" -ne 0

    cp "$ARCHIVE_PKG" "$TMP/arch/"
    python3 - "$M" "$TMP/bad-manifest.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
d["qualified_release"]["package"]["sha256"] = "00" * 32
json.dump(d, open(sys.argv[2], "w"), indent=2)
PYEOF
    if python3 "$R" --manifest "$TMP/bad-manifest.json" --archive-dir "$TMP/arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
    t "archive/provenance disagreement rejected (rc=$rc)" test "$rc" -ne 0
else
    echo "SKIP incorrect/disagreeing archive checks (local archive absent)"
fi

if python3 "$R" --manifest "$M" --env-pin 1111111111111111111111111111111111111111111111111111111111111111 \
    --actual-sha256 1111111111111111111111111111111111111111111111111111111111111111 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "explicit pin cannot bypass provenance (rc=$rc)" test "$rc" -ne 0

# embedded-executable mismatch maps to --actual-sha256 disagreement
if python3 "$R" --manifest "$M" --actual-sha256 cb95bd26ef7681cf9edc0efa6a5dca3a7a7e6a20d5cad3c3e2e0e09cbacf2a31 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "historical disk pin rejected as actual (rc=$rc)" test "$rc" -ne 0

python3 - "$M" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
q = d["qualified_release"]
assert q["package_version"] == "0.1.0-8.17"
assert q["status"] == "qualified-clean-source-proof-booted"
assert q["source_commit"] == "db04f55d900a591b98d9b87f463263beba0fef35"
assert q["source_tree"] == "e16ce8fa7192864929c7a89da2a3e12722423148"
assert q["source_tree_clean"] is True
assert q["embedded_disk_sha256"] == "3957f4e88c6fe86b32d3d41b6931873e707636dac60e17487f36a0f9f23563e1"
assert q["audit_status"]["AUD-03"] == "CLOSED"
pa = q["physical_acceptance"]
assert pa["status"] == "passed"
assert pa["embedded_disk_sha256"] == "3957f4e88c6fe86b32d3d41b6931873e707636dac60e17487f36a0f9f23563e1"
assert pa["accounting"]["previous_generation"] == 26
assert pa["accounting"]["generation"] == 28
assert pa["accounting"]["previous_nv_debits"] == 54
assert pa["accounting"]["nv_debits"] == 58
assert pa["accounting"]["nv_cap"] == 200
assert pa["latest_observed_nv_debits"] == 58
assert pa["rollout_target"]["kernel_package"] == "linux-omarchy 1:7.3.11-1"
assert pa["rollout_target"]["kernel"] == "7.3.11-1-omarchy"
assert pa["rollout_target"]["systemd"] == "262.2-1"
assert pa["rollout_target"]["raw_manifest_sha256"] == "b9d70f02d28f39f0676d4b58ac02348d16fff7713dd218c1cb5d58a3b6764d04"
assert pa["rollout_target"]["bound_manifest_sha256"] == "88e3ce1f0bfa75b7d113d117230a492b59eab6aa4db22a288483641cc447d4a6"
assert pa["rollout_target"]["authenticode_sha256"] == "3fbbab7f969a30145c32801531a4db8724691d2df9d51a25c7d6b8318fc6a3f6"
assert pa["rollout_target"]["enrollment_bundle_sha256"] == "76905391995498c637aae7f71e1c8200bd3b0d31bb5edb53ce9b4c17bf46e37f"
assert pa["rollout_target"]["receipt"] == "/var/lib/omafaze-g4-successor-20261227230846/generation-receipt.json"
assert pa["rollout_target"]["predecessor_uki_entry"] == "omafaze-49f26dd2c4b966dbf4e3ecf5dccb3d078d69e25719836e03a082582704dd2d7e.efi"
assert pa["transition_proof_boot"]["boot_id"] == "415c9042-afb4-4033-be0d-bffbb702ae17"
assert pa["transition_proof_boot"]["finalized_at"] == "2026-12-27T17:40:48Z"
assert pa["transition_proof_boot"]["journal_sha256"] == "eb453b4454cb8cc7ae250a225220e25f002c988fce7c8f60f61838f80c1adebe"
assert pa["transition_proof_boot"]["hook_log_sha256"] == "ec4248d22f508360b5ac6f21c7756cd92fdd0d6b8d196416ce637bbf08517bfc"
assert pa["fresh_finalized_boot"]["boot_id"] == "c948360e-7feb-4331-84c5-89798e01a22c"
assert pa["fresh_finalized_boot"]["timestamp"] == "2026-12-27T17:43:16Z"
assert pa["fresh_finalized_boot"]["journal_sha256"] == "2c6f97fe1e639f63646034ca414b8f3143028fc417a6f013bf965e92387b7d2d"
assert pa["fresh_finalized_boot"]["hook_log_sha256"] == "ec4248d22f508360b5ac6f21c7756cd92fdd0d6b8d196416ce637bbf08517bfc"
assert pa["fresh_finalized_boot"]["baseline_refresh"]["nv_debits"] == 0
assert pa["fresh_finalized_boot"]["baseline_refresh"]["old_generation"] == 26
assert pa["fresh_finalized_boot"]["baseline_refresh"]["new_generation"] == 28
assert pa["previous_qualified_physical_acceptance"]["finalized_manifest_sha256"].startswith("dba38073")
assert q["package"]["sha256"] == "ca410b266f58ba271cf2a64ac6e467d5f951ea739648d5315edb7468dcafeccb"
assert q["components"]["coordinator"] == "ff4ebd970cb1ebd90df21c04bcc02385e361a14bb26e5981408fe6d142dfb515"
assert q["components"]["disk"] == "3957f4e88c6fe86b32d3d41b6931873e707636dac60e17487f36a0f9f23563e1"
assert q["components"]["sync"] == "0d3806821b85ead320bf007632817ca021c2d912b6654de6ff4f20fa588bf5be"
assert q["regular_file_sha256"]["usr/bin/omafaze-auto-reconcile"] == "11ea7a5e8c004d9ad5c0e7968cb8bc36715f30b5a37a27c8e0934c1a4f5764bf"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/esp-cleanup-dryrun.py"] == "4a0ea1243d7e3e93c4a2d13b62198e7dfff4c2054974c3c92af4e084fa66828c"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g3-baseline-epoch.py"] == "e37a05d2bb9bfe28a2f62036afffb1abb219b580980fcca908c7664a3f296f2a"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g3-verify-candidate.sh"] == "3716dd7178f0dcef89544bca1dd08d5df585b3893263ef6ab39c1ee486a281c6"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-insyde-recovery.sh"] == "824352fb187f3f4e056198ba534c201b7784d77402e31b14bf94eae18a8064d9"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-production-successor.sh"] == "76809d1af688969f2f1aca0029266c311ea29899bac4f44f8adfa64a7ed3b0e0"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/lib-efivar-db.sh"] == "848b7f395874bae0c18b5c9feb57b2a045838139df8b771a837e95ed9e09d0da"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup"] == "d5945763f7ed4402c4b82f4718a29cd25da5ec13194542f7ea00e0ee79b47627"
assert q["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/resolve-release-pin.py"] == "63ae4818441cdfd09dd4a61501e1f8fef7bfa4eb523d85cac11ef8b17b22fe3b"
assert q["regular_file_sha256"]["usr/share/omafaze-disk/build-source.json"] == "ee9d77db3abfd9a256f5b540a14e56fd8448d5798e402151409971685bcc70cb"
assert q["paired_native_package"]["sha256"] == "7bad2297bb932413131a765d49e1d70001f0549bb3c9b109552d44ea8bfdc141"
# Shipped manifest cannot contain its own hash (self-exclusion).
assert "usr/share/omafaze-disk/release-provenance.json" not in q["regular_file_sha256"]
h816 = d["qualified_release_0_1_0_8_16_historical"]
assert h816["package_version"] == "0.1.0-8.16"
assert h816["source_commit"] == "97689346ef5b00cdf0fcf884248d48a228e95f71"
assert h816["package"]["sha256"] == "8caac9acd288b8a14316de677077be95b76b10cbba505e355c8b617faa0ea7e9"
assert h816["components"]["coordinator"] == "fe636d0eb4cfe48c9d489c5d90caebeac125e988af2581586d260e137d2a1d4e"
assert h816["components"]["disk"] == "b8b750efcad158ef2b3d942f37f7008b6d7bc676d02c18f0d626796851fbb930"
assert h816["components"]["sync"] == "3f3de4874daecc53e4085803bf62350867d8ed53ff361868d653b2a1eba47272"
assert h816["regular_file_sha256"]["usr/bin/omafaze-auto-reconcile"] == "52e0ea9cec1368d08115aeb74a550ce8036114141a914c9e950664f98d1be7b7"
assert h816["regular_file_sha256"]["usr/share/omafaze-disk/automation.conf"] == "ff70a5561e08d8c978b577deb8453dc77f351d2959fda6b1282519ac93b66724"
assert h816["regular_file_sha256"]["usr/lib/systemd/system/omafaze-cred-watch.path"] == "2d231a106dffbfb4ea7429f2e4d6b52b0ce6748a2fa7260c7f8e05f34d4f7208"
assert h816["regular_file_sha256"]["usr/lib/systemd/system/omafaze-cred-watch.service"] == "71272709f5b4e4ba87a60bd75690f2ef32f16e9cf67012282a47ede2bf1e7924"
assert h816["regular_file_sha256"]["etc/pacman.d/hooks/03-omafaze-preserve-recovery-modules.hook"] == "7baf321dff820b11d857527c83bd7f0c8ed6ed26a402aec8a7949e48a2023d5e"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/omafaze-recovery-modules"] == "dfde1cbbfb278ac4e9e9c90f89a2d73c00b30cbf161f274f9652357b5946d4e9"
assert h816["regular_file_sha256"]["usr/lib/systemd/system/omafaze-recovery-modules.service"] == "8e2b4dd5aca43704a7d7b9a0fd8c0d9f8a7a7a4e729499ddd8cecc4b8fad607d"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/lib-efivar-db.sh"] == "ee52a3b2d0343c4ad6cd3b45483d80c9569e2b633cda213e04d767c47109c39c"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-insyde-recovery.sh"] == "6ec7a38d2f4b5a9b8870759c7209558288a6353a2f0c27a1f8d4a66a807dfbcd"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-production-successor.sh"] == "89fe5c9366863e43f5df66a96efca2b283cb3b7d80baa72f9023d5658cbdff02"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/esp-cleanup-dryrun.py"] == "9e1d5133b09276742546659eba67e96ccb27329d812725b1d0e2d317005f21da"
assert h816["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup"] == "15204ae4f9af6ac4dae07882d4f81cb24d850e25db120516884c3a5d943a07b8"
assert h816["regular_file_sha256"]["usr/lib/systemd/system/omafaze-esp-cleanup.service"] == "7fc83906d6e2f9c4138bfec8a3a659b14a1a7ef01ba63b99c630b1ee31f93769"
assert h816["regular_file_sha256"]["usr/lib/systemd/system/omafaze-esp-cleanup.timer"] == "99b63cba981f25387c05b76b5d23dfc929d4ef2045732051c3c8171ac74e8772"
assert h816["paired_native_package"]["sha256"] == "7bad2297bb932413131a765d49e1d70001f0549bb3c9b109552d44ea8bfdc141"
assert h816["physical_acceptance"]["accounting"]["nv_debits"] == 42
assert h816["physical_acceptance"]["finalized_manifest_sha256"].startswith("dba38073")
assert "usr/share/omafaze-disk/release-provenance.json" not in h816["regular_file_sha256"]
h815 = d["qualified_release_0_1_0_8_15_historical"]
assert h815["package_version"] == "0.1.0-8.15"
assert h815["source_commit"] == "97689346ef5b00cdf0fcf884248d48a228e95f71"
assert h815["package"]["sha256"] == "989b2323223166b5d923ee835e90f22c7b5c6b9ccb0b8aba08410aef6b475ea2"
assert h815["components"]["disk"] == "b8b750efcad158ef2b3d942f37f7008b6d7bc676d02c18f0d626796851fbb930"
assert h815["components"]["coordinator"] == "fe636d0eb4cfe48c9d489c5d90caebeac125e988af2581586d260e137d2a1d4e"
assert h815["regular_file_sha256"]["usr/bin/omafaze-auto-reconcile"] == "fa18ab15dcbce549c895d27f3025e78282b4dcb1fe9af998965f39c24578aed4"
assert h815["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/omafaze-recovery-modules"] == "4de31e9de3b3f13b222f82f3692ecde8f929a666700b6ddf251c93fdda36439d"
h814 = d["qualified_release_0_1_0_8_14_historical"]
assert h814["package_version"] == "0.1.0-8.14"
assert h814["source_commit"] == "97689346ef5b00cdf0fcf884248d48a228e95f71"
assert h814["package"]["sha256"] == "acf14aefd3b7ba208a7cba3b4e5b503805eee2b26e02ab8d61b5096329685b19"
assert h814["components"]["disk"] == "b8b750efcad158ef2b3d942f37f7008b6d7bc676d02c18f0d626796851fbb930"
assert h814["components"]["coordinator"] == "fe636d0eb4cfe48c9d489c5d90caebeac125e988af2581586d260e137d2a1d4e"
assert h814["regular_file_sha256"]["usr/bin/omafaze-auto-reconcile"] == "3fa9d20d707a8a4f7df007d33bb1d87ebade47870ff50091fa5d07b0dbaa1770"
h813 = d["qualified_release_0_1_0_8_13_historical"]
assert h813["package_version"] == "0.1.0-8.13"
assert h813["source_commit"] == "696f2136a6dacab2b0d437784bec6f1591b77c3d"
assert h813["package"]["sha256"] == "bb2902e66ad8f3ce09f3d1248e75e145f0126af475fa089f953d0c32be02bfbe"
assert h813["components"]["disk"] == "b8b750efcad158ef2b3d942f37f7008b6d7bc676d02c18f0d626796851fbb930"
assert h813["components"]["coordinator"] == "fe636d0eb4cfe48c9d489c5d90caebeac125e988af2581586d260e137d2a1d4e"
h812 = d["qualified_release_0_1_0_8_12_historical"]
assert h812["package_version"] == "0.1.0-8.12"
assert h812["source_commit"] == "6ce97c16c09490a06f08615f28b1eb025abea427"
assert h812["package"]["sha256"] == "10022b2118d992894d689ae07c595f9df8c8ba0ad9454dab7db616f927f1e53a"
assert h812["components"]["disk"] == "b5b426e41138678168a0bc31811fa3675f42082d376829521ef6e040fc174617"
assert h812["components"]["coordinator"] == "fdcee870e8acc6f932c7d60eb26345a90077f5439e836392eaf7bb5dc11e9783"
h811 = d["qualified_release_0_1_0_8_11_historical"]
assert h811["package_version"] == "0.1.0-8.11"
assert h811["source_commit"] == "7c364dcff862b67334ffc9118008f3e604081d26"
assert h811["package"]["sha256"] == "a2dc58192fda6b5395e0a532d95e08c9ec6f73425a44e183c4339c95e4f0e055"
assert h811["components"]["disk"] == "ceef827e28b3bc9966a0f2e016f10c0f033c2b13f34944fce2639bc213fbe7b6"
assert h811["components"]["coordinator"] == "2def2e614a0b2de094aa40df8535aff6e25d73982b1854d5485a6f5a476c6576"
h810 = d["qualified_release_0_1_0_8_10_historical"]
assert h810["package_version"] == "0.1.0-8.10"
assert h810["source_commit"] == "b4b67f37b8065e5ee1f11c572863311ea2e991fa"
assert h810["package"]["sha256"] == "bf0f371b34d90c92fd7446b2596a2694fcb2019af50df39a825d19f8895936de"
assert h810["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/omafaze-esp-cleanup"] == "6042cad6c9db20ccb895b6ea0be0ef1824e2b2eca8219eb396b9c3a430843643"
h89 = d["qualified_release_0_1_0_8_9_historical"]
assert h89["package_version"] == "0.1.0-8.9"
assert h89["source_commit"] == "6006fd9adee83362d7d72410d752b071f8fa4115"
assert h89["package"]["sha256"] == "bfd8365be112bc24df9dab4d4d1d36383d9119ae1ae088223ba1ba670043b6a3"
assert h89["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-production-successor.sh"] == "89fe5c9366863e43f5df66a96efca2b283cb3b7d80baa72f9023d5658cbdff02"
h87 = d["qualified_release_0_1_0_8_7_historical"]
assert h87["package_version"] == "0.1.0-8.7"
assert h87["source_commit"] == "51222fd24d480cc86b64f7c1f144721145ba4610"
assert h87["package"]["sha256"] == "4d7852da470954ebedc93feabced8184cf8e6ea6a9d2206250450e632049490f"
assert h87["regular_file_sha256"]["usr/lib/omafaze-disk/scripts/g4-assemble-production-successor.sh"] == "6c32d8de912ebc6e5d9edd605d8e919322fa5330cf6502eb1d89fbb8e240ad6a"
h84 = d["qualified_release_0_1_0_8_4_historical"]
assert h84["package_version"] == "0.1.0-8.4"
assert h84["source_commit"] == "9b13feaa7cc9e253dc1d6d4517bc4df730dbd9ca"
assert h84["package"]["sha256"] == "6b1b1423b24ae9430291fde47d0dbde282753d6183e594601a418b5252a2f8a8"
assert h84["components"]["sync"] == "e6b66eafa2ff052f4c06393b071d000f3dcd80b64ef9aea4ff22c86b80063b62"
assert h84["paired_native_package"]["sha256"] == "7c7773f8f9fd4ad5fc8672c8ea05c2de0014ef9fdc6a083f14cbc67cec48b100"
h71 = d["qualified_release_0_1_0_7_1_historical"]
assert h71["package_version"] == "0.1.0-7.1"
assert h71["source_commit"] == "feb51073e7c051a393375a19ae9fc091f2b49bab"
assert h71["package"]["sha256"] == "af18f92f9c45e6b534690592a91825a13fc448e3e45d5328e191dd26de87a636"
assert h71["components"]["disk"] == "ceef827e28b3bc9966a0f2e016f10c0f033c2b13f34944fce2639bc213fbe7b6"
h = d["qualified_release_0_1_0_7_historical"]
assert h["package_version"] == "0.1.0-7"
assert h["source_commit"] == "e1d2e670d0ef9655bfb82bd55c6c6ce0fafcec5a"
assert h["package"]["sha256"] == "803758e09656772c1246cbff3b30cf9cf08600e190a1c0a8e08a20b65db58867"
assert h["components"]["disk"] == "d18faa9cff8bdc363468ee5ab5b47240f3ed222fbaf2e21457f6cb2d100442eb"
assert d["package"]["sha256"] == "e07204c712c6203ac819bb6bda292b2e11080cc76de0966827187e26b8f0aeb4", "historical -1 entry altered"
assert d["components"]["disk"] == "cb95bd26ef7681cf9edc0efa6a5dca3a7a7e6a20d5cad3c3e2e0e09cbacf2a31", "historical components altered"
assert "g4_permfix_candidate" in d and "g4_runtime_candidate" in d
print("historical entries distinguishable and intact")
PYEOF
t "historical packages distinguishable from qualified release" test $? -eq 0

python3 - "$M" "$TMP/old-manifest.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
del d["qualified_release"]
json.dump(d, open(sys.argv[2], "w"), indent=2)
PYEOF
if python3 "$R" --manifest "$TMP/old-manifest.json" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "manifest without qualified_release refused (rc=$rc)" test "$rc" -ne 0

echo "== loader.conf generation-aware pin"
python3 - "$TMP" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
# Genuine bound manifests are pinned vectors generated by Rust
# RootBinding::bind_manifest (see src/boot/approval.rs tests). Do not
# recompute them here: recomputing in Python is exactly how the old
# truncated-domain-only fixture hid the resolver bug.
CUR = "fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5"
CUR_BOUND = "cded16482074414293448fde97d89022cf9a01593adbd3717d4a92b338974bba"
NEXT = "1d0a8edf342efff10e26c89299d265c04cb3163275f974e9dacadef5904e3e8f"
NEXT_BOUND = "fef77b684b74b2f3c213e258d825a040cf3667c394bb7f9b269281ec3f138d02"
# Historical incorrect binding: domain + predecessor digest only.
TRUNCATED = "c2b1907bd94e16623cbdf7cfde6908b775e83092561a0468b87c3521b80b8310"
ROOT_UUID = list(bytes.fromhex("2635bc5f83594e9ba9ff8ec5cb7a8cab"))
ROOT_SLOT = 3
ROOT_HEADER = [0x42] * 32
def root_binding(**overrides):
    binding = {"uuid": list(ROOT_UUID), "slot": ROOT_SLOT, "header_sha256": list(ROOT_HEADER)}
    binding.update(overrides)
    return binding
def evidence(dirname, bound_hex, binding, boot_byte):
    d = root / dirname / "raw"; d.mkdir(parents=True, exist_ok=True)
    h = {"manifest_sha256": list(bytes.fromhex(bound_hex)), "boot_id": [boot_byte] * 16}
    if binding is not None:
        h["root"] = binding
    (d / "handoff.json").write_text(json.dumps(h))
cur = CUR
nxt = NEXT
evidence("ev-cur", CUR_BOUND, root_binding(), 0x11)
evidence("ev-next", NEXT_BOUND, root_binding(), 0x22)
evidence("ev-truncated", TRUNCATED, root_binding(), 0x44)
evidence("ev-bad-uuid", CUR_BOUND, root_binding(uuid=[ROOT_UUID[0] ^ 1] + ROOT_UUID[1:]), 0x55)
evidence("ev-bad-slot", CUR_BOUND, root_binding(slot=4), 0x66)
evidence("ev-bad-header", CUR_BOUND, root_binding(header_sha256=[0x43] * 32), 0x77)
evidence("ev-missing-root", CUR_BOUND, None, 0x1A)
evidence("ev-malformed-root", CUR_BOUND, {"uuid": ROOT_UUID[:15], "slot": 32, "header_sha256": [0] * 32}, 0x1B)
evidence("ev-extra-root", CUR_BOUND, {**root_binding(), "extra": 1}, 0x1C)
evidence("ev-forged", "00" * 32, root_binding(), 0x33)
def render(entry):
    return (f"# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\n"
            f"timeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault {entry}\n").encode()
print("NEXT_PIN=" + hashlib.sha256(render(f"omafaze-{nxt}.efi")).hexdigest())
print("CUR_PIN=" + hashlib.sha256(render(f"omafaze-{cur}.efi")).hexdigest())
Path(root / "next-sha").write_text(nxt)
PYEOF
eval "$(python3 -c "
import hashlib
cur='fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5'
print('CUR_PIN=' + hashlib.sha256(f'# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\ntimeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault omafaze-{cur}.efi\n'.encode()).hexdigest())")"
NEXT_SHA=$(cat "$TMP/next-sha")
LP="$ROOT/scripts/resolve-loader-conf-pin.py"
out=$(python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 --evidence-dir "$TMP/ev-cur" --expected-root-uuid 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab); rc=$?
t "current generation pin derived (rc=$rc)" test "$rc" -eq 0 -a "$out" = "ad71a6749f240abf8632ae33f40f714d40f4de2b7ddb019120d6b589e75e519b"
out=$(python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 --evidence-dir "$TMP/ev-cur" --expected-root-uuid 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab --expected-root-slot 3 --expected-root-header-sha256 4242424242424242424242424242424242424242424242424242424242424242); rc=$?
t "full root binding pins accepted (rc=$rc)" test "$rc" -eq 0 -a "$out" = "ad71a6749f240abf8632ae33f40f714d40f4de2b7ddb019120d6b589e75e519b"
out=$(python3 "$LP" --predecessor-sha256 "$NEXT_SHA" --evidence-dir "$TMP/ev-next" --expected-root-uuid 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab); rc=$?
t "successor generation accepted without source edits (rc=$rc)" test "$rc" -eq 0
# successor derived pin must equal independent render (recompute in shell python)
EXP_NEXT=$(python3 -c "
import hashlib
nxt=open('$TMP/next-sha').read().strip()
conf=f'# Managed by Omafaze Disk (prepare-before-advance). Previous generations remain selectable.\ntimeout 2\neditor no\nauto-entries no\nauto-firmware no\nconsole-mode keep\ndefault omafaze-{nxt}.efi\n'
print(hashlib.sha256(conf.encode()).hexdigest())")
t "successor pin equals independent render" test "$out" = "$EXP_NEXT"
out=$(python3 "$LP" --predecessor-sha256 f258bcea399efa9bb77d972d0ce4b3276c36f03c3ff18e792906942b28d85be3 --evidence-dir "$TMP/ev-cur" 2>/dev/null); rc=$?
t "historical predecessor rejected for current evidence (rc=$rc)" test "$rc" -ne 0
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 \
    --evidence-dir "$TMP/ev-cur" --expected-pin 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "conflicting explicit loader pin rejected (rc=$rc)" test "$rc" -ne 0
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877032b8c27b5 \
    --evidence-dir "$TMP/ev-forged" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "forged evidence rejected (rc=$rc)" test "$rc" -ne 0
for ev in ev-truncated ev-bad-uuid ev-bad-slot ev-bad-header ev-missing-root ev-malformed-root ev-extra-root; do
    if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 \
        --evidence-dir "$TMP/$ev" --expected-root-uuid 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab >/dev/null 2>&1; then rc=0; else rc=1; fi
    t "resolver rejects $ev (rc=$rc)" test "$rc" -ne 0
done
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 \
    --evidence-dir "$TMP/ev-cur" --expected-root-slot 4 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "conflicting expected root slot rejected (rc=$rc)" test "$rc" -ne 0
if python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 \
    --evidence-dir "$TMP/ev-cur" --expected-root-header-sha256 4343434343434343434343434343434343434343434343434343434343434343 >/dev/null 2>&1; then rc=0; else rc=1; fi
t "conflicting expected root header rejected (rc=$rc)" test "$rc" -ne 0
mkdir -p "$TMP/scan"
cp -a "$TMP/ev-forged" "$TMP/scan/omafaze-g3-unlock-evidence-forged"
cp -a "$TMP/ev-truncated" "$TMP/scan/omafaze-g3-unlock-evidence-truncated"
cp -a "$TMP/ev-cur" "$TMP/scan/omafaze-g3-unlock-evidence-valid"
out=$(python3 "$LP" --predecessor-sha256 fe678d2d112f6ad00babf86cdcfd2c0a131cc877326895fb1ccc95a4567c27b5 --evidence-scan "$TMP/scan" --expected-root-uuid 2635bc5f-8359-4e9b-a9ff-8ec5cb7a8cab); rc=$?
t "scan selects valid evidence over forged (rc=$rc)" test "$rc" -eq 0 -a "$out" = "ad71a6749f240abf8632ae33f40f714d40f4de2b7ddb019120d6b589e75e519b"

echo "== archive boundary"
mkdir -p "$TMP/empty-arch"
if python3 "$R" --manifest "$M" --archive-dir "$TMP/empty-arch" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "missing archive rejected at boundary (rc=$rc)" test "$rc" -ne 0
if python3 "$R" --manifest "$M" --archive-dir "$ROOT/packaging/arch/production" >/dev/null 2>&1; then rc=0; else rc=1; fi
t "historical archive does not satisfy qualified release (rc=$rc)" test "$rc" -ne 0

echo "== SR-10 SensitiveData conversion-site gate"
grep -rn "SensitiveData" "$ROOT"/src --include='*.rs' | sed "s|^$ROOT/||" | sort > "$TMP/sensitive-sites.txt"
cat > "$TMP/sensitive-expected.txt" <<'EOF'
src/tpm/native/early.rs:21:        SensitiveData, Signature, SymmetricDefinition,
src/tpm/native/early.rs:55:    /// plaintext credential except as TSS's zeroizing SensitiveData.
src/tpm/native/early.rs:62:    ) -> Result<(SensitiveData, T)> {
src/tpm/native/issuer.rs:2003:            SensitiveData,
src/tpm/native/issuer.rs:2186:                    Some(SensitiveData::try_from(slot_key.clone())?),
EOF
t "SensitiveData sites match audited baseline" cmp -s "$TMP/sensitive-sites.txt" "$TMP/sensitive-expected.txt"

if [[ $FAIL -eq 0 ]]; then echo "ALL RELEASE PROVENANCE TESTS PASS"; else echo "FAILURES PRESENT"; exit 1; fi
