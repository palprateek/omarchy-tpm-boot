#!/usr/bin/env python3
"""Binary TCG2 event log -> predictor YAML converter.

Tool-independent replacement for `tpm2_eventlog` (which is strict
about spec events and unavailable in some sandboxes). Parses the
Spec ID event's algorithm table for digest sizes (TCG2 entries
carry only an algorithm ID per digest, no size field), emits
exactly the fields predict-physical-uki-pcr.py consumes, in log
order. Events without a SHA-256 digest are skipped (the predictor
models the SHA-256 bank only); the spec event itself is not
emitted, so EventNum values run one behind tpm2_eventlog's
numbering (which numbers the spec event).

Event types use TCG assigned values; types not in the table below
are preserved numerically as EV_UNKNOWN_0x%08x instead of being
collapsed into an indistinguishable EV_OTHER.

Usage: tcg2-to-yaml.py <binary-log> <yaml-out>
"""
import struct
import sys

NAMES = {
    0x00000001: "EV_POST_CODE",
    0x00000003: "EV_NO_ACTION",
    0x00000004: "EV_SEPARATOR",
    0x00000005: "EV_ACTION",
    0x0000000D: "EV_IPL",
    0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT",
    0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_CODE",
    0x80000005: "EV_EFI_BOOT_SERVICES_DRIVER",
    0x80000006: "EV_EFI_RUNTIME_SERVICES_DRIVER",
    0x80000007: "EV_EFI_ACTION",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY",
    0x800000E1: "EV_EFI_PLATFORM_FIRMWARE_BLOB",
}


def event_type_name(value):
    return NAMES.get(value, f"EV_UNKNOWN_0x{value:08x}")


def convert(raw):
    off = 0
    # Spec ID entry: PCR(4) + type(4) + SHA1 digest(20) + size(4) + spec.
    _pcr, _typ = struct.unpack_from("<II", raw, off)
    off += 8 + 20
    esz = struct.unpack_from("<I", raw, off)[0]
    off += 4
    spec = raw[off:off + esz]
    alg_sizes = {}
    if len(spec) >= 28:
        nalg = struct.unpack_from("<I", spec, 24)[0]
        aoff = 28
        for _ in range(nalg):
            alg, dsz = struct.unpack_from("<HH", spec, aoff)
            aoff += 4
            alg_sizes[alg] = dsz
    off += esz
    lines = ["version: 1", "events:"]
    num = 0
    while off < len(raw):
        pcr, typ, ndig = struct.unpack_from("<III", raw, off)
        off += 12
        dig = None
        for _ in range(ndig):
            alg = struct.unpack_from("<H", raw, off)[0]
            off += 2
            dlen = alg_sizes.get(alg)
            if dlen is None:
                raise SystemExit(f"unknown digest algorithm {alg:#x} in event log")
            d = raw[off:off + dlen]
            off += dlen
            if alg == 0x000B:
                dig = d
        # Security-relevant events must carry a SHA-256 digest:
        # silently dropping a BSA/authority event would make
        # predictor event association ambiguous, so fail closed.
        if dig is None and (
            (pcr == 4 and typ == 0x80000003)
            or (pcr == 7 and typ == 0x800000E0)
        ):
            raise SystemExit(
                f"security-relevant event (PCR{pcr} type {typ:#010x}) lacks a SHA-256 digest; refusing to guess association"
            )
        esz = struct.unpack_from("<I", raw, off)[0]
        off += 4 + esz
        if dig is None:
            continue
        lines.append(f"- EventNum: {num}")
        lines.append(f"  PCRIndex: {pcr}")
        lines.append(f"  EventType: {event_type_name(typ)}")
        lines.append("  Digests:")
        lines.append("  - AlgorithmId: sha256")
        lines.append(f"    Digest: \"{dig.hex()}\"")
        num += 1
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 3:
        print("usage: tcg2-to-yaml.py <binary-log> <yaml-out>", file=sys.stderr)
        return 2
    raw = open(argv[1], "rb").read()
    open(argv[2], "w").write(convert(raw))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
