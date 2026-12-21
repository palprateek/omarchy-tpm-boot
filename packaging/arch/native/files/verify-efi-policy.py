#!/usr/bin/env python3
"""Verify a candidate kernel/PE against the pinned signer and live EFI policy.

Checks:
  * sbverify accepts the file with the pinned certificate and there is no
    second signature;
  * the signer certificate is a member of the live db ESL;
  * the Authenticode SHA-256 digest and signer certificates are absent from
    live dbx and dbxDefault revocation lists.

Only digests and paths are printed; certificate contents are not logged.
"""
import argparse
import base64
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SHA256_IMAGE_GUID = bytes.fromhex("2616c4c14c509240aca941f936934328")
X509_GUID = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
X509_SHA256_GUID = bytes.fromhex("92a4d23bc0967940b420fcf98ef103ed")
X509_SHA384_GUID = bytes.fromhex("6e877670c280e64eaad228b349a6865b")
X509_SHA512_GUID = bytes.fromhex("63bf6d440225da4cbcfa2465d2b0fe9d")


class PolicyError(Exception):
    pass


def require(cond, msg):
    if not cond:
        raise PolicyError(msg)


def pe_sections(data):
    if data[:2] != b"MZ":
        raise PolicyError("missing MZ header")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise PolicyError("missing PE signature")
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    secoff = coff + 20 + optsize
    out = []
    for i in range(nsec):
        off = secoff + i * 40
        (raw_size,) = struct.unpack_from("<I", data, off + 16)
        (raw_ptr,) = struct.unpack_from("<I", data, off + 20)
        out.append((raw_ptr, raw_size))
    return out


def pe_cert_table(data):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe_off + 4 + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise PolicyError("not PE32+")
    (num_dirs,) = struct.unpack_from("<I", data, opt + 108)
    if num_dirs < 5:
        return (0, 0)
    return struct.unpack_from("<II", data, opt + 112 + 4 * 8)


def pe_authenticode_sha256(data):
    sections = pe_sections(data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    coff = pe_off + 4
    opt = coff + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise PolicyError("not PE32+")
    (size_headers,) = struct.unpack_from("<I", data, opt + 60)
    (num_dirs,) = struct.unpack_from("<I", data, opt + 108)
    if num_dirs < 5:
        raise PolicyError("missing security directory")
    checksum_off = opt + 64
    cert_dir_off = opt + 112 + 4 * 8
    cert_va, cert_size = struct.unpack_from("<II", data, cert_dir_off)
    if cert_va == 0:
        if cert_size != 0:
            raise PolicyError("non-zero cert size at zero offset")
    else:
        if cert_size == 0 or cert_va + cert_size != len(data):
            raise PolicyError("cert table must terminate at EOF")
    h = hashlib.sha256()
    h.update(data[:checksum_off])
    h.update(data[checksum_off + 4:cert_dir_off])
    h.update(data[cert_dir_off + 8:size_headers])
    cursor = size_headers
    for raw_ptr, raw_size in sorted(sections):
        if raw_size == 0:
            continue
        if raw_ptr != cursor:
            raise PolicyError("non-contiguous PE sections")
        h.update(data[raw_ptr:raw_ptr + raw_size])
        cursor += raw_size
    end = cert_va if cert_va else len(data)
    if cursor > end:
        raise PolicyError("section overlaps certificate table")
    if end > cursor:
        h.update(data[cursor:end])
    return h.digest()


def parse_esl(body, label):
    pe_digests, cert_ders = set(), set()
    tbs256, tbs384, tbs512 = set(), set(), set()
    cur = 0
    while cur < len(body):
        require(len(body) - cur >= 28, f"{label}: truncated ESL header")
        sig_type = body[cur:cur + 16]
        list_size, header_size, sig_size = struct.unpack_from("<III", body, cur + 16)
        require(28 <= list_size <= len(body) - cur, f"{label}: invalid ESL list size")
        require(sig_size > 16, f"{label}: invalid ESL signature size")
        off = cur + 28 + header_size
        require(off < cur + list_size, f"{label}: empty ESL signature list")
        span = list_size - 28 - header_size
        require(span % sig_size == 0, f"{label}: misaligned ESL entries")
        for i in range(span // sig_size):
            payload = body[off + i * sig_size + 16: off + (i + 1) * sig_size]
            if sig_type == SHA256_IMAGE_GUID:
                require(len(payload) == 32, f"{label}: malformed SHA256 image entry")
                pe_digests.add(payload)
            elif sig_type == X509_GUID:
                require(len(payload) > 32, f"{label}: malformed X509 entry")
                cert_ders.add(payload)
            elif sig_type == X509_SHA256_GUID:
                require(len(payload) == 48, f"{label}: malformed X509_SHA256 entry")
                tbs256.add(payload[:32])
            elif sig_type == X509_SHA384_GUID:
                require(len(payload) == 64, f"{label}: malformed X509_SHA384 entry")
                tbs384.add(payload[:48])
            elif sig_type == X509_SHA512_GUID:
                require(len(payload) == 80, f"{label}: malformed X509_SHA512 entry")
                tbs512.add(payload[:64])
            else:
                raise PolicyError(f"{label}: unsupported ESL signature type {sig_type.hex()}")
        cur += list_size
    return {
        "pe_digests": pe_digests,
        "cert_ders": cert_ders,
        "tbs256": tbs256,
        "tbs384": tbs384,
        "tbs512": tbs512,
    }


def read_efivar(efivars_dir, name):
    p = Path(efivars_dir) / f"{name}-{DB_GUID}"
    if not p.exists():
        return None
    require(p.is_file() and not p.is_symlink(), f"{name} efivar is not a regular file")
    raw = p.read_bytes()
    require(len(raw) >= 4, f"{name} efivar too short")
    return raw[4:]


def der_first_child_tlv(der):
    def read_len(b, i):
        first = b[i]
        i += 1
        if first < 0x80:
            return first, i
        n = first & 0x7F
        return int.from_bytes(b[i:i + n], "big"), i + n

    require(len(der) >= 2 and der[0] == 0x30, "certificate is not a SEQUENCE")
    _len, i = read_len(der, 1)
    start = i
    require(i < len(der) and der[i] == 0x30, "tbsCertificate is not a SEQUENCE")
    _tlen, j = read_len(der, i + 1)
    end = j + _tlen
    require(end <= len(der), "tbsCertificate overruns certificate")
    return der[start:end]


def pem_cert_der(pem_path):
    text = Path(pem_path).read_text()
    chunks = text.split("-----BEGIN CERTIFICATE-----")
    require(len(chunks) >= 2, "certificate PEM has no CERTIFICATE block")
    body = chunks[1].split("-----END CERTIFICATE-----")[0]
    return base64.b64decode(b"".join(body.encode().split()))


def extract_signer_certs(data):
    va, size = pe_cert_table(data)
    require(va != 0 and size != 0, "PE image is not signed")
    blob = data[va:va + size]
    require(len(blob) >= 8, "certificate table truncated")
    dw_len = struct.unpack_from("<I", blob, 0)[0]
    require(8 <= dw_len <= len(blob), "invalid WIN_CERTIFICATE length")
    pkcs7 = blob[8:dw_len]
    proc = subprocess.run(
        ["/usr/bin/openssl", "pkcs7", "-inform", "DER", "-print_certs", "-outform", "PEM"],
        input=pkcs7, capture_output=True,
    )
    require(proc.returncode == 0, "openssl could not parse the PE PKCS#7 signature")
    certs = []
    for block in proc.stdout.split(b"-----BEGIN CERTIFICATE-----")[1:]:
        b64 = block.split(b"-----END CERTIFICATE-----")[0]
        certs.append(base64.b64decode(b"".join(b64.split())))
    require(len(certs) >= 1, "PE signature contains no certificate")
    return certs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--file", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--efivars-dir", default="/sys/firmware/efi/efivars")
    args = ap.parse_args()
    try:
        path = Path(args.file)
        require(path.is_file() and not path.is_symlink(), "candidate file missing or unsafe")
        cert_path = Path(args.cert)
        require(cert_path.is_file() and not cert_path.is_symlink(), "signer certificate missing or unsafe")
        proc = subprocess.run(["/usr/bin/sbverify", "--cert", str(cert_path), str(path)],
                              capture_output=True, text=True)
        require(proc.returncode == 0, "sbverify rejected the candidate signature")
        listing = subprocess.run(["/usr/bin/sbverify", "--list", str(path)],
                                 capture_output=True, text=True)
        require(listing.returncode == 0, "sbverify --list failed")
        require(not any(line.strip() == "signature 2" for line in listing.stdout.splitlines()),
                "candidate carries a second signature")

        data = path.read_bytes()
        auth = pe_authenticode_sha256(data)
        signer_certs = extract_signer_certs(data)
        pinned = pem_cert_der(cert_path)
        require(any(c == pinned for c in signer_certs),
                "PE signature does not contain the pinned signer certificate")

        db_body = read_efivar(args.efivars_dir, "db")
        require(db_body is not None and len(db_body) > 0, "live db EFI variable missing or empty")
        db = parse_esl(db_body, "db")
        pinned_tbs = [
            hashlib.sha256(der_first_child_tlv(pinned)).digest(),
            hashlib.sha384(der_first_child_tlv(pinned)).digest(),
            hashlib.sha512(der_first_child_tlv(pinned)).digest(),
        ]
        in_db = (pinned in db["cert_ders"] or
                 pinned_tbs[0] in db["tbs256"] or
                 pinned_tbs[1] in db["tbs384"] or
                 pinned_tbs[2] in db["tbs512"])
        require(in_db, "pinned signer certificate is not a member of live db")

        for rev_name in ("dbx", "dbxDefault"):
            body = read_efivar(args.efivars_dir, rev_name)
            if body is None:
                continue
            if len(body) == 0:
                continue
            rev = parse_esl(body, rev_name)
            cert_tbs = []
            for c in signer_certs:
                cert_tbs.append((
                    hashlib.sha256(der_first_child_tlv(c)).digest(),
                    hashlib.sha384(der_first_child_tlv(c)).digest(),
                    hashlib.sha512(der_first_child_tlv(c)).digest(),
                ))
            revoked = (auth in rev["pe_digests"] or
                       any(c in rev["cert_ders"] for c in signer_certs) or
                       any(t[0] in rev["tbs256"] or t[1] in rev["tbs384"] or t[2] in rev["tbs512"]
                           for t in cert_tbs))
            require(not revoked, f"candidate is revoked by live {rev_name}")
        print(f"EFI_POLICY_OK file={path} authenticode_sha256={auth.hex()} signer_cert_in_db=1 revoked=0")
    except (PolicyError, OSError, ValueError, struct.error) as exc:
        print(f"EFI_POLICY_FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
