#!/usr/bin/env python3
"""Run one protected transition on a fresh clone of a staged disposable guest.

The supplied guest shell command reads a script on stdin and runs it as root
in the fixture over the chosen loopback SSH port. It must never address the host.

Backend failure (Option 1): the persistent fixture supervisor is told
KILL_BACKEND over stdin; it kills the owned swtpm backend through a
verified pidfd and stays alive. The guest coordinator owns its ESYS
session throughout; RESTART relaunches the backend on the unchanged
simulator state. Per-run structured evidence is written to
evidence.json in the work directory.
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

    evidence = {
        "cut": CUTS[args.cut - 1] if args.cut else None,
        "failure": args.failure,
        "finalize_control": args.finalize_control,
        "work": str(work),
        "verdict": "FAIL",
    }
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

    def supervisor_command(sup, cmd, timeout=20):
        sup["owner"].stdin.write(cmd + "\n")
        sup["owner"].stdin.flush()
        if not select.select([sup["owner"].stdout], [], [], timeout)[0]:
            raise RuntimeError(f"supervisor did not answer {cmd}")
        line = sup["owner"].stdout.readline()
        supervisor_log.write(line)
        supervisor_log.flush()
        return line.strip()

    def check_supervisor_child(sup):
        pid = sup["pid"]
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
        if len(children) != 1 or int(children[0]) != sup["backend_pid"] \
                or Path(f"/proc/{children[0]}/comm").read_text().strip() != "swtpm":
            raise RuntimeError("cannot bind supervisor to its unique swtpm child")

    def start_supervisor():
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
        ready = re.fullmatch(
            r"READY (\d+) /sim/([0-9a-f-]{36}/tpm\.sock\.ctrl) (\d+) (\d+) ([0-9a-f]{64})\n", line)
        if not ready:
            raise RuntimeError("invalid simulator endpoint announcement")
        sup = {
            "owner": owner,
            "pid": int(ready[1]),
            "ctrl": ready[2],
            "backend_pid": int(ready[3]),
            "epoch": int(ready[4]),
            "state_sha256": ready[5],
            "supervisor_fd": os.pidfd_open(int(ready[1])),
            "backend_fd": os.pidfd_open(int(ready[3])),
        }
        check_supervisor_child(sup)
        return sup

    def restart_backend(sup):
        line = supervisor_command(sup, "RESTART")
        restarted = re.fullmatch(
            r"RESTARTED (\d+) ([0-9a-f-]{36}/tpm\.sock\.ctrl) (\d+) ([0-9a-f]{64})", line)
        if not restarted:
            raise RuntimeError("invalid backend restart announcement")
        os.close(sup["backend_fd"])
        sup["epoch"] = int(restarted[1])
        sup["ctrl"] = restarted[2]
        sup["backend_pid"] = int(restarted[3])
        sup["state_sha256"] = restarted[4]
        sup["backend_fd"] = os.pidfd_open(sup["backend_pid"])
        check_supervisor_child(sup)
        return sup["epoch"]

    boots = {"count": 0}

    def boot_guest(sup):
        boots["count"] += 1
        boot_number = boots["count"]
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
                    "-chardev", f"socket,id=vtpm,path={sim / sup['ctrl']}",
                    "-tpmdev", "emulator,id=tpm0,chardev=vtpm", "-device", "tpm-tis,tpmdev=tpm0"]
        (work / f"qemu-{boot_number}.argv").write_text(shlex.join(map(str, qemu_cmd)) + "\n")
        qemu = sp.Popen(qemu_cmd, env={"LD_LIBRARY_PATH": str(t / "lib")},
                        stdout=qemu_log, stderr=qemu_log)
        processes.append(qemu)
        deadline = time.monotonic() + 100
        while qemu.poll() is None and time.monotonic() < deadline:
            try:
                if guest("guest-ready", "true\n", check=False, timeout=5).returncode == 0:
                    return qemu
            except sp.TimeoutExpired:
                pass
            time.sleep(1)
        raise RuntimeError("guest did not boot")

    def poweroff(qemu):
        guest("poweroff", "sync; systemctl poweroff\n", check=False)
        qemu.wait(timeout=40)

    def stop_supervisor(sup):
        try:
            sup["owner"].stdin.write("QUIT\n")
            sup["owner"].stdin.flush()
        except (BrokenPipeError, ValueError):
            pass
        sup["owner"].stdin.close()
        sup["owner"].wait(timeout=10)

    try:
        sup = start_supervisor()
        supervisor_fd, backend_fd = sup["supervisor_fd"], sup["backend_fd"]
        evidence["supervisor"] = {
            "pid": sup["pid"], "backend_pid": sup["backend_pid"],
            "ctrl": sup["ctrl"], "epoch": sup["epoch"],
            "startup_state_sha256": sup["state_sha256"],
        }
        qemu = boot_guest(sup)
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
        evidence["baseline"] = {
            "generation": generation, "nv_debits": debits, "epoch": old_epoch,
            "anchor": before["anchor"], "witness": before["witness"],
            "boot_id": before["boot"],
        }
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
            evidence["parked"] = {
                "epoch": epoch, "anchor": parked["anchor"], "witness": parked["witness"],
                "ledger_state": parked["ledger"]["state"],
                "attempt_generation": attempt["generation"],
                "attempt_nv_debits": attempt["nv_debits"],
                "attempt_reset_count": attempt["reset_count"],
            }
            if args.failure == "backend":
                # Option 1: supervisor kills its backend via verified pidfd
                # and stays alive; this is backend-supervisor death, not
                # death of a supervisor-owned guest ESYS session (the
                # guest coordinator owns that session and stays parked).
                pre_kill = supervisor_command(sup, "STATUS")
                pre_kill_match = re.fullmatch(
                    r"STATUS alive=1 backend_pid=\d+ reset_count=(\d+) "
                    r"state_sha256=([0-9a-f]{64})", pre_kill)
                assert pre_kill_match, pre_kill
                killed = supervisor_command(sup, "KILL_BACKEND")
                killed_match = re.fullmatch(r"BACKEND_KILLED (\d+)", killed)
                assert killed_match and int(killed_match.group(1)) == sup["backend_pid"], killed
                assert select.select([backend_fd], [], [], 8)[0], "backend pidfd did not exit"
                assert not select.select([supervisor_fd], [], [], 0)[0], \
                    "supervisor must survive backend kill"
                status = supervisor_command(sup, "STATUS")
                status_match = re.fullmatch(
                    r"STATUS alive=0 backend_pid=\d+ reset_count=(\d+) "
                    r"state_sha256=([0-9a-f]{64})", status)
                assert status_match, status
                evidence["backend_kill"] = {
                    "backend_pid": sup["backend_pid"],
                    "epoch_before": old_epoch,
                    "startup_state_sha256": sup["state_sha256"],
                    "state_sha256_before_kill": pre_kill_match.group(2),
                    "state_sha256_after_kill": status_match.group(2),
                }
                evidence["same_epoch_refusal"] = {
                    "applicable": False,
                    "reason": "backend death advanced the epoch; "
                              "same-epoch predecessor refusal is the "
                              "issuer-death case (see P2.1e/P2.1f)",
                    "predecessor_epoch": old_epoch,
                }
                (work / "termination.log").write_text(
                    f"KILL_BACKEND via verified pidfd: backend pid {sup['backend_pid']} "
                    f"exited, supervisor pid {sup['pid']} alive\n")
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
                    refusal_state = fields(guest("refusal-state", "snapshot\n").stdout)
                    assert refusal_state == (parked, old_epoch)
                    evidence["same_epoch_refusal"] = {
                        "applicable": True,
                        "refused": True,
                        "message": "Pending issuer attempt cannot be recovered",
                        "state_unchanged": refusal_state == (parked, old_epoch),
                        "predecessor_epoch": old_epoch,
                    }
            if args.failure == "backend" or args.cut <= 2:
                poweroff(qemu)
                restarted_epoch = restart_backend(sup)
                backend_fd = sup["backend_fd"]
                evidence["restart"] = {
                    "epoch_after": restarted_epoch, "ctrl": sup["ctrl"],
                    "backend_pid": sup["backend_pid"],
                    "state_sha256_after_restart": sup["state_sha256"],
                }
                qemu = boot_guest(sup)
                fresh, epoch = fields(guest("fresh", "snapshot\n").stdout)
                assert epoch == restarted_epoch and epoch > old_epoch
                assert fresh["boot"] != before["boot"]
                evidence["fresh"] = {"epoch": epoch, "boot_id": fresh["boot"]}
                assert all(fresh[key] == parked[key] for key in ("ledger", "anchor", "witness"))
                fresh_attempt = fresh["ledger"].get("attempt", {})
                evidence["post_reset_intermediate_state"] = {
                    "epoch": epoch,
                    "ledger_state": fresh["ledger"]["state"],
                    "attempt_generation": fresh_attempt.get("generation"),
                    "attempt_nv_debits": fresh_attempt.get("nv_debits"),
                    "attempt_reset_count": fresh_attempt.get("reset_count"),
                    "anchor": fresh["anchor"],
                    "witness": fresh["witness"],
                }
                if "same_epoch_refusal" in evidence:
                    evidence["same_epoch_refusal"]["live_epoch_after_restart"] = epoch
                fresh_handles = guest("sessions-fresh", "session_handles\n").stdout
                assert fresh_handles == initial_handles
                if args.cut == 4:
                    def saved_sessions(text):
                        handles, capture = [], False
                        for line in text.splitlines():
                            if line.startswith("handles-saved-session"):
                                capture = True
                            elif capture and line.startswith("- "):
                                handles.append(line[2:])
                            elif capture:
                                capture = False
                        return handles

                    evidence["saved_context_refusal"] = {
                        "parked_saved_sessions": saved_sessions(parked_handles),
                        "fresh_saved_sessions": saved_sessions(fresh_handles),
                        "saved_absent_after_restart":
                            saved_sessions(fresh_handles) == [],
                        "note": "epoch-33 saved handle not present in epoch-34 "
                                "inventory; load refusal (0x1df) qualified by "
                                "isolated probe, not replayed in guest",
                    }
            result = guest("reconcile", "reconcile\n", check=False)
            if result.returncode:
                raise RuntimeError("reconciliation refused; inspect case evidence")
            assert result.stdout.strip() == "AWAITING_CANDIDATE_BOOT"
            assert writer_events(result.stderr) == (committed_events if args.cut <= 2 else [])
        after, epoch = fields(guest("after", "snapshot\n").stdout)
        retry = args.cut in (1, 2)
        equals_idle(after, generation + 1, debits + (4 if retry else 2))
        evidence["after"] = {
            "epoch": epoch, "generation": after["ledger"]["generation"],
            "nv_debits": after["ledger"]["nv_debits"],
            "anchor": after["anchor"], "witness": after["witness"],
            "boot_id": after["boot"],
        }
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
            poweroff(qemu)
            restart_backend(sup)
            backend_fd = sup["backend_fd"]
            qemu = boot_guest(sup)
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
            poweroff(qemu)
            restart_backend(sup)
            backend_fd = sup["backend_fd"]
            qemu = boot_guest(sup)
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
        evidence["verdict"] = "PASS"
        poweroff(qemu)
        stop_supervisor(sup)
        os.close(supervisor_fd)
        os.close(backend_fd)
        print(f"PASS protected transition and replay/accounting checks: {work}")
    except Exception as exc:
        evidence["error"] = repr(exc)
        raise
    finally:
        (work / "evidence.json").write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n")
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
