#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Say clearly when a release would not carry the vendor's license public keys.

Without them no license file verifies, so no paid feature can be switched on in
any official package or image. This checks two things:

  * every recipe that builds a program which checks a license (the control
    plane and the signer) bakes the keys in;
  * with --require, LICENSE_KEYS_B64 holds comma-separated base64 PEM Ed25519
    public keys.

With --binary, it also proves that the programs carry those keys. It never
reads or prints a private key.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VARIABLE = "trstctl.com/trstctl/internal/license.builtinPubKeysB64"
# SubjectPublicKeyInfo of an Ed25519 key: this prefix and 32 bytes.
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
CHECKS_LICENSE = re.compile(r"\./cmd/trstctl(-signer)?([\s\"'\\]|$)")
RECIPES = ("deploy/docker/Dockerfile*", "scripts/release/*.sh", "scripts/release/*.py")
# The demo image signs its own license with a throwaway key.
EXEMPT_STAGES = ("demo-build",)


def statements(text: str) -> list[str]:
    """Shell and Dockerfile lines with continuations joined, comments dropped."""
    joined = re.sub(r"\\\n\s*", " ", text)
    return [line for line in joined.splitlines() if not line.lstrip().startswith("#")]


def recipe_findings(root: Path = ROOT) -> list[str]:
    findings, seen = [], 0
    for pattern in RECIPES:
        for path in sorted(root.glob(pattern)):
            if path.name == Path(__file__).name or path.name.endswith("_selftest.py"):
                continue
            name = path.relative_to(root).as_posix()
            if path.name == "standalone-bundle.py":
                seen += 1
                if VARIABLE not in path.read_text():
                    findings.append(f"{name} builds the standalone programs without the license keys")
                continue
            stage = ""
            for line in statements(path.read_text()):
                if line.startswith("FROM "):
                    stage = line.split()[-1]
                if "go build" not in line or not CHECKS_LICENSE.search(line) or stage in EXEMPT_STAGES:
                    continue
                seen += 1
                if VARIABLE not in line and "license_ldflags" not in line:
                    findings.append(f"{name} builds a program that checks a license without the keys: {line.strip()[:160]}")
    if seen < 4:
        findings.append(f"found only {seen} build recipes; the check no longer reads them")
    return findings


def keys(value: str) -> list[str]:
    """The keys of the value, or an error that says what is wrong."""
    if not value.strip():
        raise ValueError("LICENSE_KEYS_B64 is empty: the repository variable TRSTCTL_LICENSE_KEYS_B64 is not set. "
                         "No license would verify in this release. The owner sets it to the vendor's public key(s).")
    out = []
    for number, item in enumerate(value.split(","), 1):
        try:
            pem = base64.b64decode(item, validate=True).decode("ascii")
            body = "".join(re.fullmatch(r"-----BEGIN PUBLIC KEY-----(.*)-----END PUBLIC KEY-----\s*",
                                        pem, re.S).group(1).split())
            der = base64.b64decode(body, validate=True)
        except (ValueError, AttributeError) as err:
            raise ValueError(f"LICENSE_KEYS_B64 entry {number} is not a base64 PEM public key") from err
        if len(der) != len(ED25519_PREFIX) + 32 or not der.startswith(ED25519_PREFIX):
            raise ValueError(f"LICENSE_KEYS_B64 entry {number} is not an Ed25519 public key")
        out.append(item)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--require", action="store_true", help="fail when the keys are missing or wrong")
    parser.add_argument("--binary", action="append", default=[], type=Path, help="a program that must carry the keys")
    args = parser.parse_args()
    findings = recipe_findings()
    value = os.environ.get("LICENSE_KEYS_B64", "")
    if args.require or args.binary:
        try:
            keys(value)
        except ValueError as err:
            findings.append(str(err))
        else:
            findings += [f"{p.name} does not carry the license keys" for p in args.binary
                         if value.encode() not in p.read_bytes()]
    for finding in findings:
        print(f"::error::{finding}" if os.environ.get("GITHUB_ACTIONS") else f"license keys: {finding}")
    if not findings:
        print("license keys: OK")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
