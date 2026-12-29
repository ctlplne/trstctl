#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Forged and stale cases for check-license-keys.py. Makes no key that signs."""

import base64
import importlib.util
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("check", Path(__file__).with_name("check-license-keys.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def pem(der):
    body = base64.b64encode(der).decode()
    return base64.b64encode(f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n".encode()).decode()


good = pem(check.ED25519_PREFIX + bytes(range(32)))
assert check.keys(good) == [good] and len(check.keys(f"{good},{good}")) == 2
for bad in ("", "  ", "not base64!", base64.b64encode(b"text").decode(), pem(b"x" * 44),
            pem(check.ED25519_PREFIX + b"short"), good + ",", base64.b64encode(b"-----BEGIN PRIVATE KEY-----").decode()):
    try:
        check.keys(bad)
    except ValueError:
        continue
    raise AssertionError(f"accepted {bad!r}")

assert check.recipe_findings() == [], check.recipe_findings()
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "deploy/docker").mkdir(parents=True)
    forged = "FROM golang AS build\nRUN go build -ldflags \"${LDFLAGS}\" \\\n  -o /out/s ./cmd/trstctl-signer\n"
    (root / "deploy/docker/Dockerfile.forged").write_text(forged)
    found = check.recipe_findings(root)
    assert any("Dockerfile.forged" in f for f in found), found
    assert any("no longer reads" in f for f in found), found
print("license key check: forged and stale cases refused")
