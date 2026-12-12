#!/usr/bin/env python3
"""Disposable swtpm and regular-file LUKS2 integration fixture."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


BASE = Path("/tmp/opencode/omafaze-tuple-lifecycle")
ROOT = Path("/fixture")
DATA = ROOT / "tpm.sock"
CONTROL = ROOT / "tpm.sock.ctrl"
IMAGE = ROOT / "volume.img"
INDEX = "0x01502001"
OTHER_INDEX = "0x01502002"
PCRS = (4, 7, 11, 12)
SELECTION = "sha256:" + ",".join(map(str, PCRS))
ATTRS = "policywrite|nt=extend|policydelete|authread|platformcreate"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_directory(path):
    info = path.lstat()
    require(
        path == path.resolve() and stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700,
        f"unsafe fixture directory: {path}",
    )


def launch():
    require(os.geteuid() != 0, "the fixture must run as an unprivileged user")
    BASE.mkdir(mode=0o700, exist_ok=True)
    private_directory(BASE)
    work = Path(tempfile.mkdtemp(dir=BASE, prefix="run-"))
    private_directory(work)
    args = [
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--clearenv", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
        "--proc", "/proc", "--dev", "/dev", "--dir", "/run",
        "--bind", str(work), str(ROOT), "--ro-bind", str(Path(__file__).resolve()), "/test.py",
        "--setenv", "HOME", str(ROOT), "--setenv", "TMPDIR", str(ROOT),
        "--setenv", "PATH", "/usr/bin", "--setenv", "LC_ALL", "C",
        "--chdir", str(ROOT),
    ]
    if bundle := os.environ.get("OMAFAZE_SWTPM_BUNDLE"):
        # Optional, previously verified unprivileged swtpm package extraction.
        bundle = Path(bundle).resolve(strict=True)
        require(bundle.is_relative_to("/tmp/opencode") and not bundle.is_relative_to(BASE),
                "simulator bundle must be separate from the fixture under /tmp/opencode")
        args += [
            "--ro-bind", str(bundle), "/sim-tools",
            "--setenv", "PATH", "/sim-tools/usr/bin:/usr/bin",
            "--setenv", "LD_LIBRARY_PATH", "/sim-tools/usr/lib:/sim-tools/usr/lib/swtpm",
        ]
    print(f"Disposable fixture: {work}", flush=True)
    return subprocess.run([*args, "/usr/bin/python3", "/test.py", "--isolated"], check=False).returncode


def command(args, *, data=None, reject=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=30, check=False)
    error = result.stderr.decode(errors="replace")
    if reject is None:
        require(result.returncode == 0, f"{args[0]} failed ({result.returncode}): {error}")
    else:
        require(result.returncode != 0 and re.search(reject, error, re.IGNORECASE),
                f"{args[0]} did not produce the expected rejection: {error}")
    return result.stdout


class Simulator:
    process = None

    def start(self):
        require(self.process is None and not os.path.lexists(DATA) and not os.path.lexists(CONTROL),
                "simulator sockets must be created by a fresh process")
        Path("state").mkdir(mode=0o700, exist_ok=True)
        private_directory(ROOT / "state")
        with open("swtpm.stderr", "ab") as log:
            self.process = subprocess.Popen([
                "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={ROOT}/state",
                "--server", f"type=unixio,path={DATA},mode=0600",
                "--ctrl", f"type=unixio,path={CONTROL},mode=0600",
                "--flags", "not-need-init,startup-clear",
            ], stdout=subprocess.DEVNULL, stderr=log)
        for _ in range(100):
            require(self.process.poll() is None, "swtpm failed; see swtpm.stderr")
            if DATA.is_socket() and CONTROL.is_socket():
                self.verify_socket(DATA)
                self.verify_socket(CONTROL)
                return
            time.sleep(0.02)
        raise RuntimeError("simulator sockets did not become ready")

    def verify_socket(self, path):
        require(self.process is not None and self.process.poll() is None, "no live simulator")
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o777 == 0o600, f"unsafe simulator socket: {path}")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2)
            conn.connect(str(path))
            credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", credentials)
            require(pid == self.process.pid and uid == os.getuid(), "unexpected simulator peer")

    def tpm(self, tool, *args, reject=None):
        self.verify_socket(DATA)
        self.verify_socket(CONTROL)
        return command([f"tpm2_{tool}", "-T", f"swtpm:path={DATA}", *args], reject=reject)

    def stop(self):
        if self.process is None:
            return
        process = self.process
        try:
            if process.poll() is None:
                self.verify_socket(CONTROL)
                command(["swtpm_ioctl", "--unix", str(CONTROL), "-s"])
                process.wait(timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            self.process = None
            for path in (DATA, CONTROL):
                if os.path.lexists(path):
                    info = path.lstat()
                    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
                            f"refusing to remove non-simulator entry: {path}")
                    path.unlink()

    def boot(self, tuple_events):
        self.tpm("shutdown", "-c")
        self.stop()
        self.start()
        self.tpm("changeauth", "-c", "p", "file:p.auth")
        for pcr, event in zip(PCRS, tuple_events, strict=True):
            if event is not None:
                self.tpm("pcrextend", f"{pcr}:sha256={event.hex()}")

    @contextlib.contextmanager
    def session(self, trial=False):
        with tempfile.NamedTemporaryFile(dir=ROOT, suffix=".ctx") as context:
            args = [] if trial else ["--policy-session"]
            self.tpm("startauthsession", *args, "-S", context.name)
            try:
                yield context.name
            finally:
                self.tpm("flushcontext", context.name)


def digest(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def content(path):
    return Path(path).read_bytes()


def write(path, data):
    Path(path).write_bytes(data)


def private_file(path, allowed_modes=(0o600,)):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
            and info.st_mode & 0o777 in allowed_modes and path == path.resolve(),
            f"unsafe fixture file: {path}")


def luks(operation, *options, data=None, reject=None):
    private_file(IMAGE)
    return command(["cryptsetup", operation, *options, str(IMAGE)], data=data, reject=reject)


def make_volume():
    with IMAGE.open("xb") as image:
        image.truncate(32 * 1024 * 1024)
    write("manual.key", os.urandom(32))
    write("slot.key", os.urandom(32))
    luks("luksFormat", "--batch-mode", "--type", "luks2", "--pbkdf", "pbkdf2",
         "--pbkdf-force-iterations", "1000", "--key-file", "manual.key", "--key-slot", "0")
    # The slot credential is a random passphrase; the volume key stays inside cryptsetup.
    private_file(IMAGE)
    command(["cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "pbkdf2",
             "--pbkdf-force-iterations", "1000", "--key-file", "manual.key",
             "--new-key-slot", "1", str(IMAGE), "slot.key"])
    luks("luksHeaderBackup", "--header-backup-file", "header.old")


def test_slot(key, slot):
    private_file(ROOT / key)
    luks("open", "--type", "luks2", "--test-passphrase", "--key-slot", slot, "--key-file", key)


def restore_header():
    private_file(ROOT / "header.old", (0o400,))
    luks("luksHeaderRestore", "--batch-mode", "--header-backup-file", "header.old")


class Lifecycle:
    def __init__(self, sim):
        self.sim = sim
        self.tpm = sim.tpm
        self.history = []

    def administration(self, ctx, delete=False):
        hierarchy = "e" if delete else "o"
        self.tpm("policysecret", "-S", ctx, "-c", hierarchy, f"file:{hierarchy}.auth")
        command_name = "NV_UndefineSpaceSpecial" if delete else "NV_Extend"
        self.tpm("policycommandcode", "-S", ctx, "-L", "admin.digest", f"TPM2_CC_{command_name}")

    def define_anchor(self, index=INDEX):
        self.tpm("nvdefine", "-C", "p", "-P", "file:p.auth", "-a", ATTRS, "-s", "32",
                 "-L", "admin.policy", index)

    def init_anchor(self):
        # Fixture only: hierarchy authorization stands in for separate production
        # command-grant authorities. No hierarchy credentials leave this namespace.
        for hierarchy in ("o", "p", "e"):
            write(f"{hierarchy}.auth", os.urandom(24))
            self.tpm("changeauth", "-c", hierarchy, f"file:{hierarchy}.auth")
        for delete, name in [(False, "extend.branch"), (True, "delete.branch")]:
            with self.sim.session(trial=True) as ctx:
                self.administration(ctx, delete)
                write(name, content("admin.digest"))
        with self.sim.session(trial=True) as ctx:
            self.tpm("policyor", "-S", ctx, "-l", "sha256:extend.branch,delete.branch",
                     "-L", "admin.policy")
        self.define_anchor()
        initial_name = self.name()
        genesis = os.urandom(32)
        self.extend(genesis)
        self.name_pinned = self.name()
        require(initial_name != self.name_pinned, "WRITTEN did not change NV Name")
        require(self.anchor() == digest(bytes(32), genesis), "incorrect genesis")
        self.tpm("nvextend", "-C", "p", "-P", "file:p.auth", "-i", "commitment", INDEX,
                 reject=r"0x00000[19]49|authorization type|not authorized|NV authorization")
        self.tpm("nvundefine", "-C", "o", "-P", "file:o.auth", INDEX,
                 reject=r"policy session|authorization|0x00000")
        self.tpm("nvundefine", "-C", "p", "-P", "file:p.auth", INDEX,
                 reject=r"policy session|authorization|0x00000")

    def name(self, index=INDEX):
        text = self.tpm("nvreadpublic", index).decode()
        name = re.search(r"^\s+name:\s+([0-9a-f]+)$", text, re.I | re.M)
        require(name is not None, f"missing NV Name for {index}")
        return bytes.fromhex(name.group(1))

    def anchor(self, index=INDEX):
        data = self.tpm("nvread", "-C", index, "-s", "32", index)
        require(len(data) == 32, "unexpected rollback index size")
        return data

    def extend(self, commitment, index=INDEX):
        write("commitment", commitment)
        with self.sim.session() as ctx:
            self.administration(ctx)
            self.tpm("policyor", "-S", ctx, "-l", "sha256:extend.branch,delete.branch")
            self.tpm("nvextend", "-C", index, "-P", f"session:{ctx}", "-i", "commitment", index)
        if index == INDEX:
            self.history.append(commitment)

    def delete_anchor(self):
        with self.sim.session() as ctx:
            self.administration(ctx, delete=True)
            self.tpm("policyor", "-S", ctx, "-l", "sha256:extend.branch,delete.branch")
            self.tpm("nvundefine", "-C", "p", "-P", "file:p.auth", "-S", ctx, INDEX)

    def begin_signer(self, signer):
        command(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                 "-out", f"{signer}.pem"])
        command(["openssl", "pkey", "-in", f"{signer}.pem", "-pubout", "-out", f"{signer}.pub"])
        self.tpm("loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256", "-u", f"{signer}.pub",
                 "-n", f"{signer}.name", "-c", f"{signer}.ctx")
        self.tpm("flushcontext", "-t")

    def seal(self):
        self.begin_signer("signer")
        self.begin_signer("other")
        write("policy.ref", os.urandom(32))
        with self.sim.session(trial=True) as ctx:
            self.tpm("policyauthorize", "-S", ctx, "-n", "signer.name", "-q", "policy.ref")
            self.tpm("policycommandcode", "-S", ctx, "-L", "unseal.policy", "TPM2_CC_Unseal")
        self.primary()
        self.tpm("create", "-g", "sha256", "-C", "primary.ctx", "-L", "unseal.policy",
                 "-a", "fixedtpm|fixedparent", "-i", "slot.key", "-u", "sealed.pub", "-r", "sealed.priv")
        self.tpm("flushcontext", "-t")
        Path("slot.key").unlink()

    def primary(self):
        self.tpm("createprimary", "-C", "o", "-P", "file:o.auth", "-g", "sha256", "-G", "rsa",
                 "-c", "primary.ctx")
        self.tpm("flushcontext", "-t")

    def branch(self, events, output):
        values = b"".join(bytes(32) if event is None else digest(bytes(32), event) for event in events)
        write("branch.pcr", values)
        with self.sim.session(trial=True) as ctx:
            self.tpm("policypcr", "-S", ctx, "-l", SELECTION, "-f", "branch.pcr", "-L", output)
        return content(output)

    def pcr_policy(self, ctx, approval, *, trial_branch=None, reject=None):
        if trial_branch is None:
            self.tpm("policypcr", "-S", ctx, "-l", SELECTION)
        else:
            self.tpm("policypcr", "-S", ctx, "-l", SELECTION, "-f", trial_branch)
        branches = sorted(approval.glob("branch.*"))
        if len(branches) == 2:
            self.tpm("policyor", "-S", ctx, "-l", "sha256:" + ",".join(map(str, branches)),
                     reject=reject)

    def approve(self, label, value, *tuples):
        approval = Path(label)
        approval.mkdir(mode=0o700)
        require(1 <= len(tuples) <= 2 and len(tuples) == len(set(tuples)), "invalid tuple set")
        for i, events in enumerate(tuples):
            self.branch(events, approval / f"branch.{i}")
        write(approval / "anchor", value)
        write(approval / "name", self.name_pinned)
        first_values = b"".join(bytes(32) if event is None else digest(bytes(32), event)
                                for event in tuples[0])
        write("first.pcr", first_values)
        with self.sim.session(trial=True) as ctx:
            self.pcr_policy(ctx, approval, trial_branch="first.pcr")
            self.tpm("policynv", "-S", ctx, "-i", str(approval / "anchor"), "-L",
                     str(approval / "approved"), INDEX, "eq")
        branch_digests = [content(path) for path in sorted(approval.glob("branch.*"))]
        pcr = branch_digests[0] if len(branch_digests) == 1 else digest(
            bytes(32), struct.pack(">I", 0x171), *branch_digests
        )
        expected = digest(pcr, struct.pack(">I", 0x149), digest(value, bytes(4)), self.name_pinned)
        require(content(approval / "approved") == expected, "PolicyNV digest disagreement")
        self.sign(approval, "signer", approval / "signature")
        return approval

    def sign(self, approval, signer, output):
        write("message", content(approval / "approved") + content("policy.ref"))
        command(["openssl", "dgst", "-sha256", "-sign", f"{signer}.pem",
                 "-out", str(output), "message"])

    def unseal(self, approval, failure=None, *, index=INDEX, signer="signer",
               signature=None, before_unseal=None, restore_session=False):
        with self.sim.session() as ctx:
            self.pcr_policy(ctx, approval, reject=r"0x000001c4" if failure == "mixed" else None)
            if failure == "mixed":
                return
            nv_rejection = {"anchor": r"0x00000126|policy check failed",
                            "missing": r"0x0000018b|handle is not correct"}.get(failure)
            self.tpm("policynv", "-S", ctx, "-i", str(approval / "anchor"), index, "eq",
                     reject=nv_rejection)
            if nv_rejection:
                return
            # The signature is verified in the TPM. A signature from the wrong
            # signer may be valid, but its resulting authPolicy cannot unseal.
            self.tpm("loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256", "-u", f"{signer}.pub",
                     "-c", "verify.ctx")
            write("message", content(approval / "approved") + content("policy.ref"))
            self.tpm("verifysignature", "-c", "verify.ctx", "-g", "sha256", "-f", "rsassa",
                     "-m", "message", "-s", str(signature or approval / "signature"), "-t", "ticket",
                     reject=r"0x000002db|signature is not valid" if failure == "signature" else None)
            self.tpm("flushcontext", "-t")
            if failure == "signature":
                return
            self.tpm("policyauthorize", "-S", ctx, "-i", str(approval / "approved"),
                     "-n", f"{signer}.name", "-q", "policy.ref", "-t", "ticket",
                     reject=r"0x000001c4" if failure == "identity" else None)
            if failure == "identity":
                return
            self.tpm("policycommandcode", "-S", ctx, "TPM2_CC_Unseal")
            self.primary()
            self.tpm("load", "-C", "primary.ctx", "-u", "sealed.pub", "-r", "sealed.priv",
                     "-c", "object.ctx")
            self.tpm("flushcontext", "-t")
            if restore_session:
                # tpm2-tools ContextSaves the policy session after updating
                # the context file. Verify the TPM has a saved session, then
                # archive and remove its on-disk serialization.
                saved = self.tpm("getcap", "handles-saved-session")
                require(b"0x" in saved, "TPM has no saved policy session")
                Path(ctx).rename("attacker.session")
            if before_unseal:
                before_unseal()
            if restore_session:
                # Restore the exact context saved before the phase change.
                shutil.copyfile("attacker.session", ctx)
                Path("attacker.session").unlink()
            unseal_rejection = {
                "policy": r"0x0000099d|policy check failed",
                "phase": r"0x00000128|PCR have changed",
            }.get(failure)
            key = self.tpm("unseal", "-c", "object.ctx", "-p", f"session:{ctx}",
                           reject=unseal_rejection)
            self.tpm("flushcontext", "-t")
            if failure is None:
                require(len(key) == 32, "unexpected sealed slot credential size")
                luks("open", "--type", "luks2", "--test-passphrase", "--key-slot", "1",
                     "--key-file", "-", data=key)
            else:
                require(not key, "negative case returned secret")


def publish(path, data, *, crash_at=None):
    temporary = path.with_suffix(".tmp")
    with temporary.open("xb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    if crash_at == "before-rename":
        os.kill(os.getpid(), signal.SIGKILL)
    os.replace(temporary, path)
    if crash_at == "after-rename":
        os.kill(os.getpid(), signal.SIGKILL)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def extend_once(lifecycle, next_value, *, interrupt=None, publish_crash=None):
    """Fixture journal models recovery of an intent, independent of production I/O."""
    before = lifecycle.anchor()
    commitment = os.urandom(32)
    successor = digest(before, commitment)
    value = next_value(successor)
    intent = Path("extend.intent")
    publish(intent, json.dumps([part.hex() for part in (before, commitment, successor)]).encode())
    if interrupt != "before-extend":
        lifecycle.extend(commitment)
    if interrupt == "after-extend":
        # The command committed, but no reconciled marker has been published.
        # Restart the TPM against the same persisted state, not a snapshot.
        lifecycle.sim.boot((None,) * len(PCRS))
        require(not Path("published").exists(), "fixture retained a published marker")
    if publish_crash:
        child = os.fork()
        if child == 0:
            publish(Path("published"), value.name.encode(), crash_at=publish_crash)
            os._exit(1)
        _, status = os.waitpid(child, 0)
        require(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL,
                "publisher did not hit the requested crash boundary")
        require(lifecycle.anchor() == successor, "publication crash changed the TPM anchor")
        temporary = Path("published.tmp")
        if temporary.exists():
            private_file(ROOT / temporary)
            require(content(temporary) == value.name.encode(), "unexpected orphan content")
            temporary.unlink()
    for _ in range(3):
        previous, recorded_intent, expected = map(bytes.fromhex, json.loads(content(intent)))
        require(digest(previous, recorded_intent) == expected, "corrupt fixture intent")
        actual = lifecycle.anchor()
        if actual == previous:
            lifecycle.extend(recorded_intent)
            actual = lifecycle.anchor()
        require(actual == expected, "unexpected live anchor after update")
        publish(Path("published"), value.name.encode())
    Path("published").unlink()
    return value


def snapshot(sim, name):
    sim.tpm("shutdown", "-c")
    sim.stop()
    shutil.copytree("state", name)
    sim.start()
    sim.tpm("changeauth", "-c", "p", "file:p.auth")


def archive_boot(name, approval, events, header):
    backup = Path(name)
    backup.mkdir(mode=0o700)
    shutil.copytree(approval, backup / "approval")
    shutil.copyfile(header, backup / "header")
    # These are synthetic measured-boot events. No real UKI is assembled or
    # executed here. The TPM evaluates the actual PCR extends in each boot.
    write(backup / "boot.events", json.dumps([event.hex() if event else None for event in events]).encode())
    write(backup / "metadata", json.dumps({"anchor": content(approval / "anchor").hex()}).encode())
    return backup


def restore_boot(backup):
    boot = Path("active-boot")
    if boot.exists():
        boot.rename("superseded-boot")
    shutil.copytree(backup, boot)
    require(bytes.fromhex(json.loads(content(boot / "metadata"))["anchor"])
            == content(boot / "approval" / "anchor"), "restored boot metadata inconsistent")
    events = tuple(bytes.fromhex(event) if event else None
                   for event in json.loads(content(boot / "boot.events")))
    return boot / "approval", events


def scenario(sim):
    make_volume()
    test_slot("manual.key", "0")
    lab = Lifecycle(sim)
    lab.init_anchor()
    lab.seal()
    original = (None,) * len(PCRS)
    candidate = tuple(os.urandom(32) for _ in PCRS)
    initial = lab.approve("initial", lab.anchor(), original)
    old_backup = archive_boot("obsolete-boot", initial, original, "header.old")
    lab.unseal(initial)
    snapshot(sim, "state-before-rollout")
    print("PASS: initial exact-tuple unseal and LUKS slot usability", flush=True)

    transition = extend_once(lab, lambda value: lab.approve("transition", value, original, candidate),
                             interrupt="after-extend", publish_crash="before-rename")
    lab.unseal(transition)
    for mask in range(1, (1 << len(PCRS)) - 1):
        mixed = tuple(event if mask & (1 << i) else None for i, event in enumerate(candidate))
        sim.boot(mixed)
        lab.unseal(transition, "mixed")
    sim.boot(candidate)
    lab.unseal(transition)
    print("PASS: old/candidate transition unseal, all 14 mixed tuples rejected, extension recovered",
          flush=True)

    # Forward-cancel demonstrated on a snapshot-restored TPM state so the
    # finalization scenario below can continue from the transition anchor:
    # extend to the deterministic cancel anchor with an old-only approval,
    # verify the predecessor unseals and the candidate is revoked, then
    # restore the transition-era simulator state byte-for-byte.
    snapshot(sim, "state-at-transition")
    transition_value = content(transition / "anchor")
    require(lab.anchor() == transition_value, "snapshot did not preserve transition anchor")
    cancel = extend_once(lab, lambda value: lab.approve("cancel", value, original))
    lab.history.pop()  # cancel commitment belongs to the restored snapshot branch only
    require(lab.anchor() == content(cancel / "anchor"), "cancel extend did not advance anchor")
    sim.boot(candidate)
    lab.unseal(cancel, "identity")  # PolicyAuthorize rejects candidate PCR branch at cancel anchor
    sim.boot(original)
    lab.unseal(cancel)
    lab.unseal(transition, "anchor")
    print("PASS: forward-cancel advances anchor, predecessor unseals, candidate revoked",
          flush=True)
    sim.tpm("shutdown", "-c")
    sim.stop()
    shutil.rmtree("state")
    shutil.copytree("state-at-transition", "state")
    sim.start()
    sim.tpm("changeauth", "-c", "p", "file:p.auth")
    require(lab.anchor() == transition_value, "restore did not return to transition anchor")
    sim.boot(candidate)
    lab.unseal(transition)

    lab.unseal(transition, "phase", restore_session=True, before_unseal=lambda: sim.tpm(
        "pcrextend", f"11:sha256={digest(b'omafaze-disk/early-unlock-closed/v1').hex()}"
    ))
    sim.boot(candidate)
    # A session that passed PolicyNV before the extend is still authorized
    # without a phase change. This is a negative security result, not a bypass
    # of a design with an enforced end of the early phase.
    final = None

    def finalize_at_old_pcr_phase():
        nonlocal final
        final = extend_once(lab, lambda value: lab.approve("final", value, candidate),
                            publish_crash="after-rename")

    lab.unseal(transition, before_unseal=finalize_at_old_pcr_phase)
    require(final is not None, "finalization callback did not run")
    lab.unseal(final)
    lab.unseal(transition, "anchor")
    damaged = bytearray(content(final / "signature"))
    damaged[len(damaged) // 2] ^= 1
    write("damaged.sig", damaged)
    lab.unseal(final, "signature", signature=Path("damaged.sig"))
    lab.sign(final, "other", "other.sig")
    lab.unseal(final, "policy", signer="other", signature=Path("other.sig"))

    # Use a different definition, but reconstruct identical contents via the
    # actual extend chain to test Name binding independently of NV equality.
    lab.define_anchor(OTHER_INDEX)
    for commitment in lab.history:
        lab.extend(commitment, OTHER_INDEX)
    require(lab.anchor(OTHER_INDEX) == lab.anchor() and lab.name(OTHER_INDEX) != lab.name(),
            "wrong-identity fixture does not isolate Name")
    lab.unseal(final, "identity", index=OTHER_INDEX)
    print("PASS: tampered approval, wrong signing key, wrong NV Name with identical value", flush=True)
    print("PASS: PCR phase exit invalidates a cached policy session; NV extend alone does not",
          flush=True)

    luks("config", "--label", "new-generation")
    luks("luksHeaderBackup", "--header-backup-file", "header.new")
    require(content("header.new") != content("header.old"), "header change not observable")
    new_backup = archive_boot("current-boot", final, candidate, "header.new")
    restore_boot(new_backup)
    restore_header()
    lab.unseal(final)
    lab.unseal(transition, "anchor")
    old_approval, old_events = restore_boot(old_backup)
    header = ROOT / "active-boot" / "header"
    private_file(header)
    luks("luksHeaderRestore", "--batch-mode", "--header-backup-file", str(header))
    sim.boot(old_events)
    lab.unseal(transition, "anchor")
    lab.unseal(old_approval, "anchor")
    lab.unseal(final, "identity")
    print("PASS: revocation after restoring header, original measured tuple and old approvals",
          flush=True)

    current = candidate
    for epoch in range(2, 4):
        next_tuple = tuple(os.urandom(32) for _ in PCRS)
        sim.boot(current)
        rolling = extend_once(
            lab, lambda value: lab.approve(f"transition-{epoch}", value, current, next_tuple),
            interrupt="before-extend",
        )
        lab.unseal(rolling)
        sim.boot(next_tuple)
        lab.unseal(rolling)
        new_final = extend_once(lab, lambda value: lab.approve(f"final-{epoch}", value, next_tuple))
        lab.unseal(new_final)
        lab.unseal(rolling, "anchor")
        current = next_tuple
    sim.boot(current)
    lab.unseal(new_final)
    lab.delete_anchor()
    sim.tpm("nvreadpublic", INDEX, reject=r"0x0000018b|handle is not correct")
    lab.unseal(new_final, "missing")
    sim.stop()
    try:
        lab.anchor()
    except RuntimeError as error:
        require("no live simulator" in str(error), f"unexpected outage behavior: {error}")
    else:
        raise RuntimeError("anchor read succeeded with the simulator stopped")
    test_slot("manual.key", "0")
    print("PASS: repeated generations, TPM restart, NV deletion and independent manual recovery",
          flush=True)

    # Counterexample by design: rolling back the simulator's own storage
    # rewinds the trust anchor. External artifact rollback tests above never
    # change the simulator's persisted state.
    Path("state").rename("state-after-testing")
    shutil.copytree("state-before-rollout", "state")
    sim.start()
    sim.tpm("changeauth", "-c", "p", "file:p.auth")
    lab.unseal(initial)
    print("PASS: rolling back software TPM storage re-enables the old approval; outside hardware model",
          flush=True)
    platform_value = lab.anchor()
    sim.tpm("clear", "-c", "p", "file:p.auth")
    require(lab.anchor() == platform_value, "simulated Clear unexpectedly removed platform NV")
    sim.tpm("changeauth", "-c", "o", "file:o.auth")
    lab.primary()
    sim.tpm("load", "-C", "primary.ctx", "-u", "sealed.pub", "-r", "sealed.priv", "-c", "object.ctx",
            reject=r"0x000001df|integrity check failed")
    test_slot("manual.key", "0")
    print("PASS: TPM Clear kept platform anchor but invalidated the old storage-hierarchy sealed object",
          flush=True)


def isolated():
    private_directory(ROOT)
    require(Path.cwd() == ROOT and os.geteuid() != 0 and not Path("/boot").exists()
            and not any(name.startswith("tpm") for name in os.listdir("/dev")),
            "unexpected sandbox layout")
    require(not os.path.lexists(IMAGE), "refusing to reuse a LUKS fixture")
    sim = Simulator()
    try:
        sim.start()
        scenario(sim)
    finally:
        sim.stop()
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["--isolated"]:
        sys.exit(isolated())
    if sys.argv[1:]:
        sys.exit("Usage: python3 scripts/test-tuple-lifecycle.py")
    sys.exit(launch())
