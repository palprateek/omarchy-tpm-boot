#!/usr/bin/env python3
"""Pidfd-based interruption supervisor for Gate 7 Phase B.

Launches exactly one coordinator child in its own session, validates
its identity (PID > 1, /proc/<pid>/exe, exact argv, starttime),
opens a pidfd for it, and only signals through that pidfd after
re-validating identity. It never signals by PID number alone, never
uses process groups, and never kills on timeout or on an unverified
or mismatched process: those outcomes are recorded in the evidence
directory and reported to the caller.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time

POLL_SECONDS = 0.05
IDENTITY_TIMEOUT_SECONDS = 10.0
REAP_TIMEOUT_SECONDS = 10.0


class SupervisorError(Exception):
    pass


def proc_identity(pid):
    """Return {'exe', 'argv', 'starttime'} for pid or raise SupervisorError."""
    if pid <= 1:
        raise SupervisorError(f"refusing PID {pid}")
    stat_path = f"/proc/{pid}/stat"
    try:
        with open(stat_path, "rb") as fh:
            stat_text = fh.read().decode("utf-8", "surrogateescape")
    except OSError as exc:
        raise SupervisorError(f"cannot read {stat_path}: {exc}") from exc
    # comm may contain spaces/parentheses; fields after final ')' start
    # at field 3, so starttime (field 22) is index 19 of the remainder.
    rparen = stat_text.rfind(")")
    if rparen < 0:
        raise SupervisorError(f"malformed stat for pid {pid}")
    remainder = stat_text[rparen + 2:].split()
    if len(remainder) < 20:
        raise SupervisorError(f"short stat for pid {pid}")
    starttime = remainder[19]
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise SupervisorError(f"cannot read cmdline for pid {pid}: {exc}") from exc
    argv = [
        part.decode("utf-8", "surrogateescape")
        for part in raw.split(b"\0")
        if part
    ]
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError as exc:
        raise SupervisorError(f"cannot read exe link for pid {pid}: {exc}") from exc
    if exe.endswith(" (deleted)"):
        raise SupervisorError(f"executable for pid {pid} is deleted: {exe}")
    return {"exe": exe, "argv": argv, "starttime": starttime}


def signal_via_pidfd(pidfd, sig):
    if hasattr(signal, "pidfd_send_signal"):
        signal.pidfd_send_signal(pidfd, sig)
        return
    raise SupervisorError("pidfd_send_signal unsupported on this platform")


def validate_identity(pid, expected_exe, expected_argv):
    ident = proc_identity(pid)
    if ident["exe"] != expected_exe:
        raise SupervisorError(
            f"exe mismatch for pid {pid}: {ident['exe']} != {expected_exe}")
    if ident["argv"] != expected_argv:
        raise SupervisorError(
            f"argv mismatch for pid {pid}: {ident['argv']} != {expected_argv}")
    return ident


def write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--staged", required=True)
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--cut", required=True)
    parser.add_argument("--phase", required=True)
    parser.add_argument("--luks-file", required=True)
    parser.add_argument("--fixture-dir", required=True)
    parser.add_argument("--tcti", required=True)
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    args = parser.parse_args(argv)

    if not os.path.isabs(args.staged):
        parser.error("--staged must be an absolute path")
    evidence = args.evidence_dir
    ev_stat = os.lstat(evidence)
    import stat as statmod
    if statmod.S_ISLNK(ev_stat.st_mode) or not statmod.S_ISDIR(ev_stat.st_mode):
        print(f"SUPERVISOR_FAILED evidence dir is not a real directory: {evidence}",
              file=sys.stderr)
        return 2

    expected_argv = [
        args.staged,
        "physical-extend",
        "--luks-file", args.luks_file,
        "--fixture-dir", args.fixture_dir,
        "--phase", args.phase,
    ]
    child_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": args.fixture_dir,
        "OMAFAZE_PHYSICAL_FIXTURE": "DISPOSABLE-PHYSICAL-FIXTURE",
        "OMAFAZE_ROLLOUT_CUT": args.cut,
        "PHYSICAL_TCTI": args.tcti,
    }
    # Preserve only an explicitly-passed passphrase file reference from
    # the caller's environment (test fixtures); never ambient cuts or
    # TCTI values beyond the --tcti argument above.
    if os.environ.get("OMAFAZE_FIXTURE_PASSPHRASE_FILE"):
        child_env["OMAFAZE_FIXTURE_PASSPHRASE_FILE"] = \
            os.environ["OMAFAZE_FIXTURE_PASSPHRASE_FILE"]

    out_path = os.path.join(evidence, f"{args.tag}.out")
    err_path = os.path.join(evidence, f"{args.tag}.err")
    pid_path = os.path.join(evidence, f"{args.tag}.pid.json")
    status_path = os.path.join(evidence, f"{args.tag}.status.json")
    for path in (out_path, err_path, pid_path, status_path):
        if os.path.lexists(path):
            print(f"SUPERVISOR_FAILED evidence file already exists: {path}",
                  file=sys.stderr)
            return 2

    interrupted = {"signal": None}

    def _handler(signum, _frame):
        if interrupted["signal"] is None:
            interrupted["signal"] = signum

    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)

    with open(out_path, "xb") as out_fh, open(err_path, "xb") as err_fh:
        try:
            child = subprocess.Popen(
                expected_argv,
                stdin=subprocess.DEVNULL,
                stdout=out_fh,
                stderr=err_fh,
                env=child_env,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            print(f"SUPERVISOR_FAILED cannot launch coordinator: {exc}",
                  file=sys.stderr)
            return 2

        status = {
            "tag": args.tag,
            "cut": args.cut,
            "phase": args.phase,
            "supervisor_pid": os.getpid(),
            "coordinator_pid": child.pid,
            "expected_exe": args.staged,
            "expected_argv": expected_argv,
            "marker_seen": False,
            "signaled_via_pidfd": False,
            "outcome": "running",
        }
        pidfd = None
        identity = None
        try:
            if child.pid <= 1:
                raise SupervisorError(f"refusing coordinator PID {child.pid}")
            deadline = time.monotonic() + IDENTITY_TIMEOUT_SECONDS
            while time.monotonic() < deadline and identity is None:
                if child.poll() is not None:
                    raise SupervisorError(
                        f"coordinator exited during identity validation "
                        f"rc={child.returncode}")
                try:
                    identity = validate_identity(
                        child.pid, args.staged, expected_argv)
                except SupervisorError:
                    time.sleep(POLL_SECONDS)
            if identity is None:
                raise SupervisorError(
                    "coordinator identity never matched expected exe/argv")
            status["coordinator_starttime"] = identity["starttime"]
            status["coordinator_exe"] = identity["exe"]
            if not hasattr(os, "pidfd_open") or not hasattr(
                    signal, "pidfd_send_signal"):
                raise SupervisorError(
                    "pidfd_open/pidfd_send_signal unsupported; refusing "
                    "PID-based signaling")
            pidfd = os.pidfd_open(child.pid)
            write_json(pid_path, status)

            marker = f"OMAFAZE_ROLLOUT_CUT:{args.cut}".encode()
            deadline = time.monotonic() + args.timeout_seconds
            outcome = None
            while True:
                if interrupted["signal"] is not None:
                    outcome = "operator-interrupted"
                    break
                try:
                    with open(err_path, "rb") as fh:
                        if marker in fh.read():
                            status["marker_seen"] = True
                            outcome = "marker-killed"
                            break
                except OSError:
                    pass
                rc = child.poll()
                if rc is not None:
                    status["coordinator_returncode"] = rc
                    outcome = "exited-before-marker"
                    break
                if time.monotonic() >= deadline:
                    outcome = "timeout-surviving"
                    break
                time.sleep(POLL_SECONDS)

            if outcome in ("marker-killed", "operator-interrupted"):
                # Re-validate against the pidfd-bound process record
                # immediately before signaling; pidfd_send_signal
                # targets the opened process description, not a bare
                # (possibly reused) PID number.
                current = validate_identity(child.pid, args.staged, expected_argv)
                if current["starttime"] != identity["starttime"]:
                    raise SupervisorError("coordinator starttime changed")
                signal_via_pidfd(pidfd, signal.SIGKILL)
                status["signaled_via_pidfd"] = True
                try:
                    status["coordinator_returncode"] = \
                        child.wait(timeout=REAP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    status["outcome"] = "killed-but-not-reaped"
                    write_json(status_path, status)
                    print(f"SUPERVISOR_FAILED killed coordinator pid={child.pid} "
                          f"but it was not reaped within "
                          f"{REAP_TIMEOUT_SECONDS}s; tag={args.tag}", file=sys.stderr)
                    return 5
                status["outcome"] = outcome
                write_json(status_path, status)
                print(f"SUPERVISOR_KILLED tag={args.tag} cut={args.cut} "
                      f"coordinator_pid={child.pid} "
                      f"supervisor_pid={os.getpid()} outcome={outcome}")
                return 0 if outcome == "marker-killed" else 130

            # Timeout or early exit: never kill, never retry. Record
            # the surviving coordinator identity for the operator.
            status["outcome"] = outcome
            if outcome == "timeout-surviving" and child.poll() is None:
                try:
                    current = validate_identity(
                        child.pid, args.staged, expected_argv)
                    status["surviving_starttime"] = current["starttime"]
                except SupervisorError as exc:
                    status["surviving_identity_error"] = str(exc)
            write_json(status_path, status)
            if outcome == "timeout-surviving":
                print(f"SUPERVISOR_FAILED timeout after {args.timeout_seconds}s; "
                      f"coordinator SURVIVING pid={child.pid} "
                      f"tag={args.tag}; evidence in {evidence}; "
                      f"do not proceed automatically", file=sys.stderr)
                # Detach without killing: child keeps its own session.
                child = None
                return 4
            print(f"SUPERVISOR_FAILED coordinator exited before marker "
                  f"tag={args.tag} rc={status.get('coordinator_returncode')}; "
                  f"evidence in {evidence}", file=sys.stderr)
            return 3
        except SupervisorError as exc:
            status["outcome"] = "validation-failed"
            status["error"] = str(exc)
            try:
                write_json(status_path, status)
            except OSError:
                pass
            print(f"SUPERVISOR_FAILED {exc}; evidence in {evidence}; "
                  f"coordinator pid={child.pid} was NOT signaled by this "
                  f"supervisor", file=sys.stderr)
            child = None  # detach; never signal an unverified process
            return 2
        finally:
            if pidfd is not None:
                try:
                    os.close(pidfd)
                except OSError:
                    pass


if __name__ == "__main__":
    sys.exit(main())
