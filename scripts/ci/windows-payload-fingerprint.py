#!/usr/bin/env python3
"""Print the signature-independent payload digest of a Windows PE file (N0076).

The digest is the Authenticode image hash (SHA-256): the checksum field, the
certificate-table directory entry and the certificate table itself are left
out, so the same built image has the same value before and after signing.
Trailing zero padding (the 8-byte alignment a signer adds before the
certificate table) is ignored. Exit 2 when the input is not a PE image.
"""
import hashlib
import struct
import sys


def pe_payload_digest(data: bytes) -> str:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE image")
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    if pe < 0x40 or pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    nsections, = struct.unpack_from("<H", data, pe + 6)
    (opt_size,) = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:
        dir_base = opt + 112
    elif magic == 0x10B:
        dir_base = opt + 96
    else:
        raise ValueError("unknown optional header")
    (nrva,) = struct.unpack_from("<I", data, dir_base - 4)
    if nrva < 5 or nrva > 16 or dir_base + 8 * nrva > len(data):
        raise ValueError("no certificate directory entry")
    checksum = opt + 64
    cert_entry = dir_base + 8 * 4
    cert_off, cert_size = struct.unpack_from("<II", data, cert_entry)
    (headers,) = struct.unpack_from("<I", data, opt + 60)
    if headers < cert_entry + 8 or headers > len(data):
        raise ValueError("bad header size")
    sections = []
    table = opt + opt_size
    for i in range(nsections):
        raw_size, raw_ptr = struct.unpack_from("<II", data, table + 40 * i + 16)
        if raw_size:
            sections.append((raw_ptr, raw_size))
    sections.sort()
    h = hashlib.sha256()
    h.update(data[:checksum])
    h.update(data[checksum + 4 : cert_entry])
    h.update(data[cert_entry + 8 : headers])
    hashed = headers
    for ptr, size in sections:
        if ptr + size > len(data):
            raise ValueError("section beyond file")
        h.update(data[ptr : ptr + size])
        hashed += size
    end = len(data)
    if cert_size:
        if cert_off < hashed or cert_off + cert_size > len(data):
            raise ValueError("bad certificate table")
        end = cert_off
    h.update(data[hashed:end].rstrip(b"\0"))
    return h.hexdigest()


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: windows-payload-fingerprint.py <file>", file=sys.stderr)
        return 64
    with open(sys.argv[1], "rb") as f:
        data = f.read()
    try:
        print(pe_payload_digest(data))
    except (ValueError, struct.error) as err:
        print(f"windows-payload-fingerprint: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
