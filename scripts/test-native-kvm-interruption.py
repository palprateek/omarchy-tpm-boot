#!/usr/bin/env python3
"""Run one protected transition on a fresh clone of a staged disposable guest.

The supplied guest shell command reads a script on stdin and runs it as root
in the fixture over the chosen loopback SSH port. It must never address the host.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import subprocess as sp
import time


CUTS = (
    "qualification-before-witness",
    "issuer-after-witness-extend",
    "issuer-after-anchor-extend",
    "qualification-before-anchor-session-retirement",
)
GUEST = r'''
set -euo pipefail
test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU
test "$(hostname)" = omafaze-guest
test ! -e /dev/virtio-ports
unset OMAFAZE_TEST_TCTI OMAFAZE_TEST_FAULT OMAFAZE_ROLLOUT_CUT
state=/var/lib/omafaze-disk
coord=/usr/local/bin/p21e-coordinator
reconcile() {
    "$coord" reconcile-protected --intent "$state/active/intent.json" \
        --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval
}
snapshot() {
    python3 - "$state/issuer" <<'PY'
import json, subprocess, sys
from pathlib import Path
issuer = Path(sys.argv[1])
ledger = json.loads((issuer / "issuer-attempt.json").read_bytes())
enroll = json.loads((issuer / "issuer-enrollment.json").read_bytes())
result = {"ledger": ledger, "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
for kind in ("anchor", "witness"):
    index = f"{enroll[kind]['index']:#010x}"
    result[kind + "_index"] = index
    result[kind] = list(subprocess.check_output(["tpm2_nvread", "-C", index, index]))
print(json.dumps(result))
PY
    tpm2_readclock
}
session_handles() {
    for capability in handles-loaded-session handles-saved-session; do
        printf '%s\n' "$capability"
        tpm2_getcap -T device:/dev/tpm0 "$capability"
    done
}
'''


def fields(output):
    data = json.loads(output.splitlines()[0])
    epoch = re.search(r"reset_count:\s+(\d+)", output)
    if epoch is None:
        raise RuntimeError("missing TPM reset count")
    return data, int(epoch[1])


def equals_idle(snapshot, generation, debits):
    ledger = snapshot["ledger"]
    assert ledger["state"] == "idle"
    assert (ledger["generation"], ledger["nv_debits"]) == (generation, debits)
    for kind in ("anchor", "witness"):
        assert snapshot[kind] == ledger[kind]["value"]


def main():
    if not __debug__:
        raise RuntimeError("qualification requires assertions; do not use Python -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="stopped guest: disk.raw, vars.fd, TPM state")
    parser.add_argument("work", type=Path, help="new private case directory")
    parser.add_argument("--backend", type=Path, required=True, help="debug native-kvm-backend")
    parser.add_argument("--qemu-tools", type=Path, required=True)
    parser.add_argument("--swtpm-tools", type=Path, required=True)
    parser.add_argument("--guest-shell", required=True, help="loopback guest shell command")
    parser.add_argument("--port", type=int, default=2222, help="loopback guest SSH port")
    parser.add_argument("--guest-coordinator", type=Path, required=True,
                        help="stripped debug disposable/fault-injection coordinator")
    parser.add_argument("--failure", choices=("issuer", "backend"))
    parser.add_argument("--cut", type=int, choices=range(1, 5))
    parser.add_argument("--finalize-control", action="store_true",
                        help="also boot the candidate, settle the rollout and verify a cold boot")
    args = parser.parse_args()
    if bool(args.failure) != bool(args.cut) or (args.failure and args.finalize_control):
        parser.error("supply both --failure and --cut, or run a control")
    work = args.work.resolve()
    work.mkdir(mode=0o700)
    sim = work / "sim"
    (sim / "state").mkdir(mode=0o700, parents=True)
    sim.chmod(0o700)
    for name in ("disk.raw", "vars.fd"):
        sp.run(["cp", "--reflink=auto", "--sparse=always", args.baseline / name, work], check=True)
    sp.run(["cp", args.baseline / "offline-issuer/simulator/state/tpm2-00.permall",
            sim / "state"], check=True)

    guest_cmd = shlex.split(args.guest_shell)
    payload = args.guest_coordinator.read_bytes()
    encoded = base64.encodebytes(payload).decode()
    payload_digest = hashlib.sha256(payload).hexdigest()
    processes = []
    supervisor_log = (work / "supervisor.log").open("w")
    qemu_log = (work / "qemu.log").open("w")

    def guest(name, script, check=True, timeout=180):
        result = sp.run(guest_cmd, input=GUEST + script, capture_output=True,
                        text=True, timeout=timeout)
        (work / f"{name}.log").write_text(result.stdout + result.stderr)
        if check:
            result.check_returncode()
        return result

    def boot():
        boot_number = len(processes) // 2 + 1
        owner = sp.Popen([
            "bwrap", "--unshare-user", "--unshare-ipc", "--unshare-uts", "--unshare-net", "--uid", "0",
            "--gid", "0", "--die-with-parent", "--clearenv", "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--bind", sim, "/sim",
            "--ro-bind", args.swtpm_tools.resolve(), "/tools",
            "--ro-bind", args.backend.resolve(), "/backend", "/backend",
        ], stdin=sp.PIPE, stdout=sp.PIPE, stderr=supervisor_log, text=True)
        processes.append(owner)
        if not select.select([owner.stdout], [], [], 8)[0]:
            raise RuntimeError("no simulator endpoint announcement")
        line = owner.stdout.readline()
        supervisor_log.write(line)
        supervisor_log.flush()
        ready = re.fullmatch(r"READY (\d+) /sim/([0-9a-f-]{36}/tpm\.sock\.ctrl)\n", line)
        if not ready:
            raise RuntimeError("invalid simulator endpoint announcement")
        pid = int(ready[1])
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
        if len(children) != 1 or Path(f"/proc/{children[0]}/comm").read_text().strip() != "swtpm":
            raise RuntimeError("cannot bind supervisor to a unique swtpm child")
        supervisor_fd = os.pidfd_open(pid)
        backend_fd = os.pidfd_open(int(children[0]))
        t = args.qemu_tools.resolve() / "usr"
        qemu_cmd = [t / "bin/qemu-system-x86_64", "-L", t / "share/qemu",
                    "-machine", "q35,smm=on,accel=kvm,kernel-irqchip=split", "-cpu", "host",
                    "-global", "driver=cfi.pflash01,property=secure,value=on",
                    "-m", "4096", "-display", "none", "-no-reboot",
                    "-serial", f"file:{work / f'serial-{boot_number}.log'}",
                    "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={t}/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
                    "-drive", f"if=pflash,unit=1,format=raw,file={work}/vars.fd",
                    "-drive", f"if=none,id=disk,format=raw,file={work}/disk.raw",
                    "-device", "virtio-blk-pci,drive=disk",
                    "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{args.port}-:22",
                    "-device", "virtio-net-pci,netdev=net0",
                    "-chardev", f"socket,id=vtpm,path={sim / ready[2]}",
                    "-tpmdev", "emulator,id=tpm0,chardev=vtpm", "-device", "tpm-tis,tpmdev=tpm0"]
        (work / f"qemu-{boot_number}.argv").write_text(shlex.join(map(str, qemu_cmd)) + "\n")
        qemu = sp.Popen(qemu_cmd, env={"LD_LIBRARY_PATH": str(t / "lib")},
                        stdout=qemu_log, stderr=qemu_log)
        processes.append(qemu)
        deadline = time.monotonic() + 100
        while qemu.poll() is None and time.monotonic() < deadline:
            try:
                if guest("guest-ready", "true\n", check=False, timeout=5).returncode == 0:
                    return owner, qemu, supervisor_fd, backend_fd
            except sp.TimeoutExpired:
                pass
            time.sleep(1)
        raise RuntimeError("guest did not boot")

    def stop(owner, qemu):
        guest("poweroff", "sync; systemctl poweroff\n", check=False)
        qemu.wait(timeout=40)
        owner.stdin.close()
        owner.wait(timeout=10)

    try:
        owner, qemu, supervisor_fd, backend_fd = boot()
        guest("install-fixture-executable", f'''
umask 077
tmp=$(mktemp /var/tmp/p21e-coordinator.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
base64 -d >"$tmp" <<'COORDINATOR'
{encoded}COORDINATOR
printf '%s  %s\\n' '{payload_digest}' "$tmp" | sha256sum --check
install -o root -g root -m 0755 "$tmp" "$coord"
''')
        guest("identity", '''
bootctl status --no-pager | grep -E 'Secure Boot:|Measured UKI:|Current Entry:'
pacman -Q omafaze-disk-guest-integration
sha256sum "$coord" "$state/active/intent.json"
omafaze-disk rollout-status
''')
        before, old_epoch = fields(guest("before", "snapshot\n").stdout)
        baseline = before["ledger"]
        generation, debits = baseline["generation"], baseline["nv_debits"]
        equals_idle(before, generation, debits)
        initial_handles = guest("sessions-before", "session_handles\n").stdout
        def writer_events(stderr):
            return [line for line in stderr.splitlines() if line.startswith("QUALIFICATION ")]

        def nv(kind):
            return f"QUALIFICATION NV_EXTEND_OK index={before[kind + '_index']}"

        def flush(kind):
            return f"QUALIFICATION POLICY_SESSION_FLUSH_OK index={before[kind + '_index']}"

        witness_events = [nv("witness"), flush("witness")]
        committed_events = witness_events + [nv("anchor"), flush("anchor")]
        if not args.cut:
            control = guest("control", "reconcile\n")
            assert control.stdout.strip() == "AWAITING_CANDIDATE_BOOT"
            assert writer_events(control.stderr) == committed_events
        else:
            cut = CUTS[args.cut - 1]
            arrival = guest("arrival", f'''
unset OMAFAZE_TEST_FAULT
export OMAFAZE_ROLLOUT_CUT={cut}
"$coord" reconcile-protected --intent "$state/active/intent.json" \
    --esp-uki-dir /boot/EFI/Linux --esp-approval-dir /boot/approval \
    >/run/p21e.stdout 2>/run/p21e.marker &
pid=$!
for ((i=0; i<1500; i++)); do
    if grep -Fxq "OMAFAZE_ROLLOUT_CUT:{cut}" /run/p21e.marker 2>/dev/null; then break; fi
    kill -0 "$pid" || {{ cat /run/p21e.marker >&2; exit 1; }}
    sleep .1
done
grep -Fxq "OMAFAZE_ROLLOUT_CUT:{cut}" /run/p21e.marker
cat /run/p21e.marker
test "$(readlink "/proc/$pid/exe")" = "$coord"
ls -l "/proc/$pid/fd" | grep -F /dev/tpmrm0
echo "$pid" >/run/p21e.pid
''')
            events_at_cut = {
                1: [],
                2: witness_events,
                3: committed_events,
                4: witness_events + [nv("anchor")],
            }
            assert writer_events(arrival.stdout) == events_at_cut[args.cut]
            parked_handles = guest("sessions-parked", "session_handles\n").stdout
            if args.cut == 4:
                assert parked_handles != initial_handles
                assert re.search(r"^handles-saved-session\n- 0x[0-9a-f]+\n$",
                                 parked_handles, re.MULTILINE)
            else:
                assert parked_handles == initial_handles
            parked, epoch = fields(guest("parked", "snapshot\n").stdout)
            assert epoch == old_epoch
            attempt = parked["ledger"]["attempt"]
            assert attempt["generation"] == generation + 1 and attempt["nv_debits"] == debits + 2
            assert attempt["reset_count"] == old_epoch
            assert attempt["witness_before"] == baseline["witness"]
            assert attempt["preparation"]["predecessor"] == baseline["anchor"]
            commitment = hashlib.sha256(
                b"omafaze-disk/disposable-issuer-attempt/v1\0"
                + json.dumps(attempt, separators=(",", ":")).encode()
            ).digest()
            witness = list(hashlib.sha256(bytes(before["witness"]) + commitment).digest())
            successor = attempt["preparation"]["successor"]["value"]
            assert parked["witness"] == (before["witness"] if args.cut == 1 else witness)
            assert parked["anchor"] == (before["anchor"] if args.cut <= 2 else successor)
            if args.failure == "backend":
                signal.pidfd_send_signal(supervisor_fd, signal.SIGKILL)
                assert select.select([supervisor_fd], [], [], 8)[0]
                assert select.select([backend_fd], [], [], 8)[0]
                (work / "termination.log").write_text("Supervisor SIGKILL; both pidfds exited\n")
                guest("issuer-still-parked", f'''
test "$(readlink "/proc/$(cat /run/p21e.pid)/exe")" = "$coord"
grep -Fx "OMAFAZE_ROLLOUT_CUT:{cut}" /run/p21e.marker
''')
                guest("unavailable", "if tpm2_readclock; then exit 1; fi\n")
            else:
                assert not select.select([backend_fd], [], [], 0)[0]
            guest("issuer-exit", '''
pid=$(cat /run/p21e.pid)
test "$(readlink "/proc/$pid/exe")" = "$coord"
kill -KILL "$pid"
for ((i=0; i<50; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then echo "Issuer exited after SIGKILL"; exit 0; fi
    sleep .1
done
exit 1
''')
            if args.failure == "issuer":
                assert not select.select([backend_fd], [], [], 0)[0]
                assert guest("sessions-surviving", "session_handles\n").stdout == initial_handles
                live, epoch = fields(guest("surviving", "snapshot\n").stdout)
                assert live == parked and epoch == old_epoch
                if args.cut <= 2:
                    refusal = guest("same-epoch-refusal", "reconcile\n", check=False)
                    assert refusal.returncode and "Pending issuer attempt cannot be recovered" in refusal.stderr
                    assert fields(guest("refusal-state", "snapshot\n").stdout) == (parked, old_epoch)
            if args.failure == "backend" or args.cut <= 2:
                stop(owner, qemu)
                os.close(supervisor_fd)
                os.close(backend_fd)
                owner, qemu, supervisor_fd, backend_fd = boot()
                fresh, epoch = fields(guest("fresh", "snapshot\n").stdout)
                assert epoch > old_epoch and fresh["boot"] != before["boot"]
                assert all(fresh[key] == parked[key] for key in ("ledger", "anchor", "witness"))
                assert guest("sessions-fresh", "session_handles\n").stdout == initial_handles
            result = guest("reconcile", "reconcile\n", check=False)
            if result.returncode:
                raise RuntimeError("reconciliation refused; inspect case evidence")
            assert result.stdout.strip() == "AWAITING_CANDIDATE_BOOT"
            assert writer_events(result.stderr) == (committed_events if args.cut <= 2 else [])
        after, epoch = fields(guest("after", "snapshot\n").stdout)
        retry = args.cut in (1, 2)
        equals_idle(after, generation + 1, debits + (4 if retry else 2))
        assert guest("sessions-after", "session_handles\n").stdout == initial_handles
        assert after["anchor"] != before["anchor"] and after["witness"] != before["witness"]
        replay = guest("replay", '''
reconcile
if "$coord" stage --bundle-dir "$state/p21e-distinct/bundle"; then exit 1; fi
''')
        assert replay.stdout.strip() == "AWAITING_CANDIDATE_BOOT"
        assert not writer_events(replay.stderr)
        assert "An active rollout transaction already exists" in replay.stderr
        assert fields(guest("replay-state", "snapshot\n").stdout) == (after, epoch)
        if args.finalize_control:
            guest("select-candidate", '''
manifest=$(python3 -c 'import json,sys; print(bytes(json.load(open(sys.argv[1]))["manifest"]).hex())' \
    "$state/active/intent.json")
bootctl set-oneshot "omafaze-$manifest.efi"
''')
            stop(owner, qemu)
            os.close(supervisor_fd)
            os.close(backend_fd)
            owner, qemu, supervisor_fd, backend_fd = boot()
            guest("candidate-boot", '''
bootctl status --no-pager | grep -E 'Secure Boot:|Measured UKI:|Current Entry:'
omafaze-disk rollout-status --check-handoff
''')
            finalized = guest("finalize", "reconcile\n")
            assert finalized.stdout.strip() == "COMPLETE"
            assert writer_events(finalized.stderr) == committed_events
            guest("settle", "omafaze-omarchy-sync finalize-boot\nomafaze-disk rollout-status\n")
            final, final_epoch = fields(guest("final", "snapshot\n").stdout)
            equals_idle(final, generation + 2, debits + 4)
            assert final["anchor"] != after["anchor"] and final["witness"] != after["witness"]
            stop(owner, qemu)
            os.close(supervisor_fd)
            os.close(backend_fd)
            owner, qemu, supervisor_fd, backend_fd = boot()
            cold, cold_epoch = fields(guest("cold", "snapshot\n").stdout)
            assert cold_epoch > final_epoch and cold["boot"] != final["boot"]
            assert all(cold[key] == final[key] for key in ("ledger", "anchor", "witness"))
            guest("cold-finalized-evidence", '''
intent="$state/p21e-distinct/bundle/intent.json"
manifest=$(python3 -c 'import json,sys; print(bytes(json.load(open(sys.argv[1]))["manifest"]).hex())' \
    "$intent")
grep -Fx "default omafaze-$manifest.efi" /boot/loader/loader.conf
env ANCHOR_INDEX=0x01500137 WITNESS_INDEX=0x01500138 \
    EXPECTED_CANDIDATE_MANIFEST_SHA256="$manifest" \
    EXPECTED_LUKS_UUID="$(cryptsetup luksUUID /dev/vda2)" \
    OUT_DIR=/var/tmp/p21e-finalized-evidence bash /var/tmp/g3-early-unlock-evidence.sh
''')
            cold_replay = guest("cold-replay", '''
if "$coord" stage --bundle-dir "$state/p21e-distinct/bundle"; then exit 1; fi
''')
            assert cold_replay.stderr and not writer_events(cold_replay.stderr)
            assert fields(guest("cold-replay-state", "snapshot\n").stdout) == (cold, cold_epoch)
        stop(owner, qemu)
        os.close(supervisor_fd)
        os.close(backend_fd)
        print(f"PASS protected transition and replay/accounting checks: {work}")
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except sp.TimeoutExpired:
                    process.kill()
                    process.wait()
        supervisor_log.close()
        qemu_log.close()


if __name__ == "__main__":
    main()
