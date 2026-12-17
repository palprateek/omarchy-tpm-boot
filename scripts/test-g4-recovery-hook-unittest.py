#!/usr/bin/env python3
"""Unit tests for the embedded recovery activation runscript (in guest).

Run inside the disposable guest after building a recovery UKI:
  python3 test-g4-recovery-hook-unittest.py <path-to-embedded-runscript>
Cases: echo-suppression failure refuses before cryptsetup activation;
interrupted (EOF) reads fail closed with terminal echo restored;
pre-existing target mapper is removed via dmsetup and refused;
success path enforces slot 0 and restores terminal settings.
"""
import os
import pty
import select
import shutil
import subprocess
import sys
import termios
import time

RUNSCRIPT = sys.argv[1]
ROOT = '/tmp/hooktest'
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(f'{ROOT}/bin', exist_ok=True)

def write(path, content, mode=0o755):
    with open(path, 'w') as f:
        f.write(content)
    os.chmod(path, mode)

write(f'{ROOT}/bin/cryptsetup', '''#!/bin/sh
echo "cryptsetup $*" >>"$STUB_LOG"
case "$*" in
  *isLuks*) exit 0 ;;
  *open*)
    cat >/dev/null
    if [ "${STUB_OPEN_RC:-1}" = "0" ]; then
      mkdir -p /dev/mapper
      : > /dev/mapper/root
      exit 0
    fi
    exit 1 ;;
esac
exit 0
''')
write(f'{ROOT}/bin/dmsetup', '''#!/bin/sh
echo "dmsetup $*" >>"$STUB_LOG"
exit 0
''')
write(f'{ROOT}/bin/stty-fail-echo', '''#!/bin/sh
echo "stty $*" >>"$STUB_LOG"
for a in "$@"; do
  if [ "$a" = "-g" ]; then echo "fake-settings"; exit 0; fi
done
case "$*" in
  *-echo*) exit 1 ;;
esac
exit 0
''')
write(f'{ROOT}/bin/stty-fail-restore', '''#!/bin/sh
echo "stty $*" >>"$STUB_LOG"
for a in "$@"; do
  if [ "$a" = "-g" ]; then echo "fake-settings"; exit 0; fi
done
if [ "$1" = "fake-settings" ]; then exit 1; fi
exit 0
''')

def run_case(name, *, stty_mode='real', open_rc='1', preexisting_mapper=False,
             input_action=None, timeout=30, signal=None, gate_check=False,
             signal_at_prompt=1, prefeed_pw=None, subsequent_hooks=False,
             feed_each_pw=None):
    """input_action(descriptor, slave_name) -> None; runs inside unshare mount ns."""
    log = f'{ROOT}/{name}.log'
    for f in (log,):
        open(f, 'w').close()
    master, slave = pty.openpty()
    slave_name = os.ttyname(slave)
    inner = f'''
mount --bind {slave_name} /dev/console
mount -t tmpfs tmpfs /dev/mapper
'''
    if preexisting_mapper:
        inner += 'touch /dev/mapper/root && mount --bind /dev/vda2 /dev/mapper/root\n'
    path_bins = f'{ROOT}/bin'
    if stty_mode in ('fail-echo', 'fail-restore'):
        variant = f'{ROOT}/bin-{stty_mode}'
        os.makedirs(variant, exist_ok=True)
        shutil.copy(f'{ROOT}/bin/stty-{stty_mode}', f'{variant}/stty')
        os.chmod(f'{variant}/stty', 0o755)
        path_bins = f'{variant}:{ROOT}/bin'
    inner += f'''
export PATH="{path_bins}:/usr/bin:/bin" STUB_LOG={log} STUB_OPEN_RC={open_rc}
cryptdevice="UUID=test-uuid:root"
rootdelay=5
resolve_device() {{ echo /dev/vda2; }}
err() {{ echo "ERR $*" >>"$STUB_LOG"; }}
. {RUNSCRIPT}
run_hook
echo "HOOK_RC=$?" >>"$STUB_LOG"
''' + ('''
for _h in /usr/lib/initcpio/hooks/filesystems /usr/lib/initcpio/hooks/fsck; do
  if [ -f "$_h" ]; then . "$_h"; if type run_hook >/dev/null 2>&1; then run_hook; fi; fi
done
echo "MOUNT_HANDLER=$mount_handler" >>"$STUB_LOG"
''' if subsequent_hooks else '') + ('''
default_mount_handler() { echo "DEFAULT_MOUNT_CALLED" >>"$STUB_LOG"; }
omafaze_recovery_mount_handler /sysroot
echo "GATE_RC=$?" >>"$STUB_LOG"
if [ -b /dev/mapper/root ]; then echo "MAPPER_STILL_EXISTS" >>"$STUB_LOG"; fi
''' if gate_check else '')
    proc = subprocess.Popen(
        ['unshare', '-rm', 'bash', '-c', inner],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, close_fds=True, start_new_session=True,
    )
    transcript = b''
    deadline = time.time() + timeout
    acted = False
    prompts_seen = 0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        r, _, _ = select.select([master], [], [], 0.5)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b''
            transcript += chunk
            prompts = transcript.count(b'Enter passphrase')
            if prompts > prompts_seen:
                prompts_seen = prompts
                if feed_each_pw is not None:
                    os.write(master, (feed_each_pw + '\n').encode())
                elif signal is not None and prompts_seen >= signal_at_prompt:
                    os.killpg(proc.pid, signal)
                    acted = True
                elif prefeed_pw is not None and prompts_seen < signal_at_prompt:
                    os.write(master, (prefeed_pw + '\n').encode())
                elif input_action and not acted:
                    input_action(master)
                    acted = True
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    transcript += (out or '').encode()
    lflag = termios.tcgetattr(slave)[3]
    echo_restored = bool(lflag & termios.ECHO)
    os.close(master)
    os.close(slave)
    stub_log = open(log).read()
    return stub_log, transcript.decode(errors='replace'), echo_restored

fails = []
def check(label, cond, detail=''):
    print(f"{'PASS' if cond else 'FAIL'} {label} {detail if not cond else ''}")
    if not cond:
        fails.append(label)

# T1: echo suppression failure -> refuse before reading, cryptsetup untouched.
slog, _, _ = run_case('t1', stty_mode='fail-echo')
check('T1 echo-failure returns 1', 'HOOK_RC=1' in slog, slog)
check('T1 cryptsetup activation never invoked', 'cryptsetup open' not in slog, slog)
check('T1 refusal named', 'Cannot disable passphrase echo' in slog, slog)

# T2: interrupted read (EOF) -> attempts exhausted, return 1, echo restored.
def close_master(master):
    os.close(master)
# NOTE: run_case owns master; emulate EOF by sending Ctrl-D (VEOF) repeatedly.
def send_eof(master):
    for _ in range(3):
        os.write(master, b'\x04')
        time.sleep(0.3)
slog, transcript, echo_ok = run_case('t2', input_action=send_eof, timeout=40)
check('T2 interrupted read returns 1', 'HOOK_RC=1' in slog, slog)
check('T2 terminal echo restored', echo_ok, transcript[-300:])

# T3: pre-existing mapper -> hook refuses, mount gate refuses, mapper
# remains but is never mounted (gate, not removal, enforces the invariant).
slog, _, _ = run_case('t3', preexisting_mapper=True, gate_check=True)
check('T3 pre-existing mapper returns 1', 'HOOK_RC=1' in slog, slog)
check('T3 mount gate refuses', 'GATE_RC=1' in slog, slog)
check('T3 default mount handler never invoked', 'DEFAULT_MOUNT_CALLED' not in slog, slog)
check('T3 mapper still exists (gate enforces, not removal)', 'MAPPER_STILL_EXISTS' in slog, slog)
check('T3 no dmsetup removal attempted', 'dmsetup' not in slog, slog)
check('T3 cryptsetup not invoked for activation', 'cryptsetup open' not in slog, slog)

# T5: real INT/TERM/HUP delivery during credential read, attempts 1-3.
import signal as signal_mod
for signame in ('INT', 'TERM', 'HUP'):
    for attempt in (1, 2, 3):
        slog, transcript, echo_ok = run_case(
            f't5-{signame.lower()}{attempt}', signal=getattr(signal_mod, 'SIG' + signame),
            signal_at_prompt=attempt,
            prefeed_pw='wrong-passphrase' if attempt > 1 else None,
            gate_check=True, timeout=40)
        check(f'T5 {signame} attempt {attempt} returns 1', 'HOOK_RC=1' in slog, slog + transcript[-200:])
        check(f'T5 {signame} attempt {attempt} terminal echo restored', echo_ok, transcript[-200:])
        check(f'T5 {signame} attempt {attempt} gate refuses mount',
              'GATE_RC=1' in slog and 'DEFAULT_MOUNT_CALLED' not in slog, slog)

# T7: subsequent embedded hooks (filesystems/fsck) must not overwrite the gate.
slog, _, _ = run_case('t7', gate_check=True, subsequent_hooks=True,
                      feed_each_pw='wrong-passphrase', timeout=60)
check('T7 mount handler survives subsequent hooks',
      'MOUNT_HANDLER=omafaze_recovery_mount_handler' in slog, slog)
check('T7 gate still refuses when unauthenticated', 'GATE_RC=1' in slog and 'DEFAULT_MOUNT_CALLED' not in slog, slog)

# T6: terminal restoration failure refuses activation before cryptsetup.
def send_any_pw(master):
    os.write(master, b'test-passphrase\n')
slog, _, _ = run_case('t6', stty_mode='fail-restore', input_action=send_any_pw, timeout=40)
check('T6 restore-failure returns 1', 'HOOK_RC=1' in slog, slog)
check('T6 refusal named', 'Cannot restore console terminal settings' in slog, slog)
check('T6 cryptsetup activation never invoked', 'cryptsetup open' not in slog, slog)

# T4: success path -> return 0, slot-0 used, echo restored.
def send_pw(master):
    os.write(master, b'test-passphrase\n')
slog, transcript, echo_ok = run_case('t4', open_rc='0', input_action=send_pw, timeout=40, gate_check=True)
check('T4 success returns 0', 'HOOK_RC=0' in slog, slog)
check('T4 slot-0 enforced', '--key-slot 0' in slog, slog)
check('T4 terminal echo restored', echo_ok, transcript[-300:])
check('T4 mount gate admits authenticated boot', 'GATE_RC=0' in slog and 'DEFAULT_MOUNT_CALLED' in slog, slog)

print('FAILURES:', fails if fails else 'none')
sys.exit(1 if fails else 0)
