#!/usr/bin/env python3
"""Production approval signer key management (Gate G2).

The approval signer is an operator-held RSA-2048 software key
(PEM). Its public half is marshalled as a canonical TPMT_PUBLIC
(unrestricted signing, RSASSA-SHA256, exponent 0) in the exact
`approval-signer.pub` format the Rust issuer/bundle verification
parses (`parse_sized_public`: u16BE size + TPMT_PUBLIC body,
marshal round-trip). The TPM Name is
`0x000B || sha256(TPMT_PUBLIC body)`; enrollment templates carry
the 32-byte digest only (Sha256Name serde), while transcripts
record the full 34-byte Name.

External-key object attributes 0x00040060 (signEncrypt +
sensitiveDataOrigin + userWithAuth; fixedTPM/fixedParent clear)
were verified loadable via ESAPI LoadExternalPublic against
swtpm, with loaded Names matching the locally derived digests.

Subcommands:
  generate --pem PATH --pub PATH     create PEM (refuses overwrite) + pub
  name     --pem PATH [--pub PATH]   print digest/full Name; verify pub if given
  verify   --pem PATH --pub PATH     recompute pub+Name from PEM, compare files

Private key handling: generated PEM is written 0600 and never
printed. This tool performs no TPM/LUKS/ESP access.
"""
import argparse
import hashlib
import os
import stat
import struct
import subprocess
import sys

# TPMA_OBJECT for an externally-loaded unrestricted signing key:
# signEncrypt(18) | sensitiveDataOrigin(5) | userWithAuth(6).
EXTERNAL_SIGNING_ATTRS = (1 << 18) | (1 << 5) | (1 << 6)
TPM_ALG_RSA = 0x0001
TPM_ALG_SHA256 = 0x000B
TPM_ALG_NULL = 0x0010
TPM_ALG_RSASSA = 0x0014


def pem_modulus(pem_path):
    out = subprocess.run(
        ["openssl", "rsa", "-in", pem_path, "-modulus", "-noout"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not out.startswith("Modulus="):
        sys.exit(f"error: unexpected openssl modulus output for {pem_path}")
    return bytes.fromhex(out.split("=", 1)[1]).lstrip(b"\x00")


def marshal_public(modulus: bytes, key_bits: int = 2048) -> bytes:
    body = struct.pack(">HHI", TPM_ALG_RSA, TPM_ALG_SHA256, EXTERNAL_SIGNING_ATTRS)
    body += struct.pack(">H", 0)  # authPolicy: empty TPM2B
    body += struct.pack(">H", TPM_ALG_NULL)  # symmetric: NULL
    body += struct.pack(">HH", TPM_ALG_RSASSA, TPM_ALG_SHA256)  # scheme + hash
    body += struct.pack(">HI", key_bits, 0)  # keyBits, exponent 0 (= 65537)
    body += struct.pack(">H", len(modulus)) + modulus
    return struct.pack(">H", len(body)) + body


def name_of(pub_blob: bytes):
    if len(pub_blob) < 2 or struct.unpack(">H", pub_blob[:2])[0] != len(pub_blob) - 2:
        sys.exit("error: public blob size prefix does not match body length")
    digest = hashlib.sha256(pub_blob[2:]).digest()
    return digest, b"\x00\x0b" + digest


def write_private(path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def cmd_generate(args):
    if os.path.exists(args.pem) or os.path.exists(args.pub):
        sys.exit("error: refusing to overwrite existing signer PEM/pub (use verify/name)")
    os.makedirs(os.path.dirname(os.path.abspath(args.pem)), exist_ok=True)
    try:
        os.chmod(os.path.dirname(os.path.abspath(args.pem)), 0o700)
    except OSError:
        pass
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA",
         "-pkeyopt", "rsa_keygen_bits:2048", "-out", args.pem],
        capture_output=True, check=True,
    )
    os.chmod(args.pem, 0o600)
    blob = marshal_public(pem_modulus(args.pem))
    fd = os.open(args.pub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, blob)
    finally:
        os.close(fd)
    digest, full = name_of(blob)
    print(f"approval signer generated: pem={args.pem} pub={args.pub}")
    print(f"name_digest_hex={digest.hex()}")
    print(f"name_full_hex={full.hex()}")


def cmd_name(args):
    blob = marshal_public(pem_modulus(args.pem))
    digest, full = name_of(blob)
    if args.pub:
        on_disk = open(args.pub, "rb").read()
        if on_disk != blob:
            sys.exit("error: pub file does not match marshalled public from PEM")
    print(f"name_digest_hex={digest.hex()}")
    print(f"name_full_hex={full.hex()}")


def cmd_verify(args):
    blob = marshal_public(pem_modulus(args.pem))
    on_disk = open(args.pub, "rb").read()
    if on_disk != blob:
        sys.exit("error: pub file mismatch vs PEM-derived public")
    digest, full = name_of(blob)
    if args.expected_digest and digest.hex() != args.expected_digest.lower():
        sys.exit("error: derived Name digest != expected")
    if args.expected_full and full.hex() != args.expected_full.lower():
        sys.exit("error: derived full Name != expected")
    print(f"verify OK name_digest_hex={digest.hex()}")
    print(f"verify OK name_full_hex={full.hex()}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--pem", required=True)
    g.add_argument("--pub", required=True)
    g.set_defaults(fn=cmd_generate)
    n = sub.add_parser("name")
    n.add_argument("--pem", required=True)
    n.add_argument("--pub")
    n.set_defaults(fn=cmd_name)
    v = sub.add_parser("verify")
    v.add_argument("--pem", required=True)
    v.add_argument("--pub", required=True)
    v.add_argument("--expected-digest")
    v.add_argument("--expected-full")
    v.set_defaults(fn=cmd_verify)
    args = ap.parse_args(argv)
    args.fn(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
