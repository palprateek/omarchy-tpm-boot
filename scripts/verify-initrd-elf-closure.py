#!/usr/bin/env python3
"""Filesystem-aware ELF dependency closure verification for an
extracted initramfs root.

Replaces archive-listing substring checks: every mandatory runtime
executable, its PT_INTERP interpreter, and the recursive DT_NEEDED
closure of each object are resolved against the actual extracted
tree using initramfs-root symlink semantics (absolute links always
re-root inside the tree; relative links resolve against the link's
directory inside the tree).  Host filesystem paths are never
consulted for in-root resolution.  Extracted binaries are never
executed; ELF metadata comes from readelf(1) only.

Loader search semantics supported (fail closed on anything else):
  * DT_NEEDED entries containing '/' only as absolute in-root paths
  * DT_RPATH (only when DT_RUNPATH absent) and DT_RUNPATH of the
    needing object, with $ORIGIN expansion only (other $ tokens and
    relative/empty entries fail closed)
  * default trusted directories /lib64, /usr/lib64, /lib, /usr/lib
  * no /etc/ld.so.cache (the runtime hook rejects it; presence is a
    hard failure here, not a search source)
Library identity is exact: a candidate must exist at dir/soname,
resolve (through in-root symlinks) to a regular ELF file, and its
DT_SONAME, when present, must equal the requested soname.
"""
import os
import subprocess
import sys
from collections import deque

DEFAULT_TRUSTED_DIRS = ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
MAX_SYMLINKS = 40


class ClosureError(Exception):
    pass


class ToolingError(Exception):
    pass


def resolve_in_root(root, vpath):
    """Resolve an absolute in-root path component by component.

    Returns (host_path_or_None, existed) where existed is True when
    any lstat on the candidate path succeeded (so a dangling final
    symlink reports (None, True)).  Raises ClosureError on symlink
    cycles, root-escape traversal, or non-directory intermediates.
    """
    if not vpath.startswith("/"):
        raise ClosureError(f"in-root path must be absolute: {vpath}")
    queue = deque(p for p in vpath.split("/") if p not in ("", "."))
    cur = []  # resolved in-root components
    seen_links = set()
    existed = False
    while queue:
        comp = queue.popleft()
        if comp == "..":
            if not cur:
                raise ClosureError(f"path escapes initramfs root: {vpath}")
            cur.pop()
            continue
        cand = "/" + "/".join(cur + [comp])
        host_path = os.path.join(root, cand.lstrip("/"))
        try:
            st = os.lstat(host_path)
        except FileNotFoundError:
            return (None, existed)
        except NotADirectoryError:
            raise ClosureError(f"non-directory intermediate in {vpath}: {cand}")
        existed = True
        if os.path.islink(host_path):
            if cand in seen_links:
                raise ClosureError(f"symlink cycle at {cand} while resolving {vpath}")
            seen_links.add(cand)
            if len(seen_links) > MAX_SYMLINKS:
                raise ClosureError(f"too many symlinks resolving {vpath}")
            target = os.readlink(host_path)
            tparts = [p for p in target.split("/") if p not in ("", ".")]
            if target.startswith("/"):
                cur = []
            # relative target: cur stays at the link's directory
            queue = deque(tparts + list(queue))
            continue
        cur.append(comp)
    return (os.path.join(root, *cur) if cur else root, existed)


def lstat_in_root(root, vpath):
    """lstat without following the final component (in-root)."""
    host_path = os.path.join(root, vpath.lstrip("/"))
    return os.lstat(host_path)


class ElfInfo:
    __slots__ = ("interp", "needed", "soname", "rpath", "runpath", "elf_type")

    def __init__(self):
        self.interp = None
        self.needed = []
        self.soname = None
        self.rpath = []
        self.runpath = []
        self.elf_type = None


def parse_elf(host_path, cache):
    if host_path in cache:
        return cache[host_path]
    try:
        out = subprocess.run(
            ["readelf", "-h", "-l", "-d", host_path],
            capture_output=True, text=True, check=True,
        ).stdout
    except FileNotFoundError:
        raise ToolingError("readelf unavailable; ELF closure verification requires it (fail closed)")
    except subprocess.CalledProcessError as e:
        raise ClosureError(f"readelf failed on {host_path}: {(e.stderr or '').strip()[:200]}")
    info = ElfInfo()
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Type:"):
            # "Type: DYN (Shared object file)" / "Type: EXEC ..."
            info.elf_type = s.split(":", 1)[1].strip().split()[0] if ":" in s else None
        elif "Requesting program interpreter:" in s:
            info.interp = s.split(":", 1)[1].strip().strip("[]")
        elif "(NEEDED)" in s:
            info.needed.append(s.split("[", 1)[1].rstrip("]").strip())
        elif "(SONAME)" in s:
            info.soname = s.split("[", 1)[1].rstrip("]").strip()
        elif "(RPATH)" in s:
            info.rpath = s.split("[", 1)[1].rstrip("]").strip().split(":")
        elif "(RUNPATH)" in s:
            info.runpath = s.split("[", 1)[1].rstrip("]").strip().split(":")
    cache[host_path] = info
    return info


def expand_search_dirs(entries, origin_dir, owner_desc):
    dirs = []
    for ent in entries:
        if ent == "":
            raise ClosureError(f"{owner_desc}: empty path element in RPATH/RUNPATH (cwd-relative, ambiguous)")
        if "$ORIGIN" in ent:
            ent = ent.replace("${ORIGIN}", origin_dir).replace("$ORIGIN", origin_dir)
        if "$" in ent:
            raise ClosureError(f"{owner_desc}: unsupported dynamic token in search path {ent!r} (fail closed)")
        if not ent.startswith("/"):
            raise ClosureError(f"{owner_desc}: relative search path {ent!r} (cwd-relative, ambiguous)")
        dirs.append(ent)
    return dirs


class Verifier:
    def __init__(self, root):
        self.root = root
        self.cache = {}

    def inroot_dir(self, host_path):
        rel = os.path.relpath(os.path.dirname(host_path), self.root)
        return "/" if rel == "." else "/" + rel.replace(os.sep, "/")

    def resolve_file(self, vpath, what):
        resolved, existed = resolve_in_root(self.root, vpath)
        if resolved is None:
            raise ClosureError(f"{what}: {vpath} missing in initramfs" + (" (dangling symlink)" if existed else ""))
        st = os.lstat(resolved)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode):
            raise ClosureError(f"{what}: {vpath} resolves to non-regular file")
        return resolved

    def find_library(self, needer_host, needer_info, soname):
        origin = self.inroot_dir(needer_host)
        desc = f"DT_NEEDED {soname} of {os.path.relpath(needer_host, self.root)}"
        if "/" in soname:
            if not soname.startswith("/"):
                raise ClosureError(f"{desc}: slash-containing relative DT_NEEDED is ambiguous (fail closed)")
            resolved, existed = resolve_in_root(self.root, soname)
            if resolved is None:
                raise ClosureError(f"{desc}: {soname} missing in initramfs" + (" (dangling symlink)" if existed else ""))
            self._check_library(resolved, os.path.basename(soname), desc)
            return resolved
        extra = []
        if needer_info.runpath:
            extra += expand_search_dirs(needer_info.runpath, origin, desc)
        elif needer_info.rpath:
            extra += expand_search_dirs(needer_info.rpath, origin, desc)
        seen_dirs = set()
        for d in extra + DEFAULT_TRUSTED_DIRS:
            cand_virt = d.rstrip("/") + "/" + soname
            # Exact-name probe: absent in this dir -> next dir (loader
            # semantics); present but dangling/not-regular -> fail.
            try:
                lstat_in_root(self.root, cand_virt)
            except FileNotFoundError:
                continue
            except NotADirectoryError:
                continue
            resolved, existed = resolve_in_root(self.root, cand_virt)
            if resolved is None:
                raise ClosureError(f"{desc}: candidate {cand_virt} is a dangling symlink")
            import stat as _stat
            if not _stat.S_ISREG(os.lstat(resolved).st_mode):
                raise ClosureError(f"{desc}: candidate {cand_virt} is not a regular file")
            self._check_library(resolved, soname, desc)
            return resolved
        raise ClosureError(f"{desc}: not found in loader search paths {[d for d in extra] + DEFAULT_TRUSTED_DIRS}")

    def _check_library(self, resolved, soname, desc):
        info = parse_elf(resolved, self.cache)
        if info.soname is not None and info.soname != soname:
            raise ClosureError(f"{desc}: identity mismatch (file SONAME {info.soname!r} != requested {soname!r})")

    def verify_object_closure(self, host_path, desc):
        """Verify interpreter (if any) + recursive DT_NEEDED closure.
        Returns set of resolved library host paths."""
        info = parse_elf(host_path, self.cache)
        if info.interp is not None:
            if not info.interp.startswith("/"):
                raise ClosureError(f"{desc}: relative PT_INTERP {info.interp!r} unsupported")
            self.resolve_file(info.interp, f"{desc} interpreter")
        elif info.needed and info.elf_type == "EXEC":
            # Shared libraries (ET_DYN without PT_INTERP) legitimately
            # have DT_NEEDED; an ET_EXEC with dependencies but no
            # interpreter is an ambiguous layout -> fail closed.
            raise ClosureError(f"{desc}: ET_EXEC with DT_NEEDED but no PT_INTERP (ambiguous static/dynamic layout)")
        visited = {host_path}
        libs = set()
        stack = [host_path]
        while stack:
            cur = stack.pop()
            cur_info = parse_elf(cur, self.cache)
            for soname in cur_info.needed:
                lib = self.find_library(cur, cur_info, soname)
                if lib not in visited:
                    visited.add(lib)
                    libs.add(lib)
                    stack.append(lib)
        return libs, info

    def verify_executable(self, candidates, label):
        chosen = None
        for cand in candidates:
            try:
                lstat_in_root(self.root, cand)
            except FileNotFoundError:
                continue
            except NotADirectoryError:
                continue
            chosen = (cand, self.resolve_file(cand, f"mandatory executable {label} ({cand})"))
            break
        if chosen is None:
            raise ClosureError(f"mandatory executable missing: {label} (tried {candidates})")
        cand, host_path = chosen
        libs, info = self.verify_object_closure(host_path, f"executable {cand}")
        kind = "static" if info.interp is None else f"interpreter {info.interp}"
        print(f"PASS {label} {cand}: ELF closure complete ({kind}, {len(libs)} libraries)")
        return host_path, libs

    def verify_tcti_device(self, soname, extra_search_from):
        if not soname:
            return
        extra = []
        for host_path in sorted(extra_search_from):
            info = parse_elf(host_path, self.cache)
            origin = self.inroot_dir(host_path)
            if info.runpath:
                extra += expand_search_dirs(info.runpath, origin, f"TCTI backend search ({os.path.relpath(host_path, self.root)})")
            elif info.rpath:
                extra += expand_search_dirs(info.rpath, origin, f"TCTI backend search ({os.path.relpath(host_path, self.root)})")
        seen = set()
        for d in extra + DEFAULT_TRUSTED_DIRS:
            cand_virt = d.rstrip("/") + "/" + soname
            if cand_virt in seen:
                continue
            seen.add(cand_virt)
            try:
                lstat_in_root(self.root, cand_virt)
            except (FileNotFoundError, NotADirectoryError):
                continue
            resolved, _ = resolve_in_root(self.root, cand_virt)
            if resolved is None:
                raise ClosureError(f"TPM TCTI device backend {soname}: candidate {cand_virt} is a dangling symlink")
            self._check_library(resolved, soname, f"TPM TCTI device backend {soname}")
            libs, _info = self.verify_object_closure(resolved, f"TPM TCTI device backend {cand_virt}")
            print(f"PASS TPM TCTI device backend {cand_virt}: closure complete ({len(libs)} libraries)")
            return
        raise ClosureError(f"TPM TCTI device backend {soname} not found in loader search paths")


DEFAULT_MANDATORY = [
    ("omafaze-disk", ["/usr/bin/omafaze-disk"]),
    ("tr", ["/usr/bin/tr"]),
    ("dmsetup", ["/usr/bin/dmsetup"]),
    ("mount", ["/usr/bin/mount", "/bin/mount"]),
    ("umount", ["/usr/bin/umount", "/bin/umount"]),
    ("blkid", ["/usr/bin/blkid", "/sbin/blkid", "/usr/sbin/blkid"]),
    ("modprobe", ["/usr/bin/modprobe", "/bin/modprobe", "/sbin/modprobe", "/usr/sbin/modprobe"]),
    ("busybox", ["/usr/bin/busybox", "/bin/busybox"]),
    ("sh", ["/usr/bin/sh", "/bin/sh"]),
]


def main(argv):
    root = None
    mandatory = None
    tcti_soname = "libtss2-tcti-device.so.0"
    args = list(argv[1:])
    custom = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--exe":
            i += 1
            if i >= len(args):
                print("FAIL: --exe requires a path", file=sys.stderr); return 2
            custom.append(args[i])
        elif a == "--tcti-soname":
            i += 1
            if i >= len(args):
                print("FAIL: --tcti-soname requires a value", file=sys.stderr); return 2
            tcti_soname = args[i]
        elif a.startswith("--"):
            print(f"FAIL: unknown option {a}", file=sys.stderr); return 2
        elif root is None:
            root = a
        else:
            print("FAIL: unexpected extra argument", file=sys.stderr); return 2
        i += 1
    if root is None:
        print("usage: verify-initrd-elf-closure.py ROOT [--exe PATH ...] [--tcti-soname NAME]", file=sys.stderr)
        return 2
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        print(f"FAIL: initramfs root {root} is not a directory", file=sys.stderr)
        return 1
    # readelf must exist; fail closed before any PASS is printed.
    import shutil
    if shutil.which("readelf") is None:
        print("FAIL: readelf unavailable; ELF closure verification requires it (fail closed)", file=sys.stderr)
        return 2
    # ld.so.cache would be a search source we deliberately do not
    # support (and the runtime hook rejects it outright).
    try:
        lstat_in_root(root, "/etc/ld.so.cache")
        print("FAIL: /etc/ld.so.cache present in initramfs (unsupported search source; runtime hook rejects it)", file=sys.stderr)
        return 1
    except (FileNotFoundError, NotADirectoryError):
        pass
    if custom:
        mandatory = [(p, [p]) for p in custom]
    else:
        mandatory = DEFAULT_MANDATORY
    v = Verifier(root)
    all_libs = set()
    try:
        for label, candidates in mandatory:
            _host, libs = v.verify_executable(candidates, label)
            all_libs |= libs
        v.verify_tcti_device(tcti_soname, all_libs)
    except ToolingError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 2
    except ClosureError as e:
        print(f"FAIL: initrd ELF closure incomplete: {e}", file=sys.stderr)
        return 1
    print("PASS initrd ELF dependency closure (filesystem-aware): PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
