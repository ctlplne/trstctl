#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Fail in the first minute of a release when a setting of the owner is missing.

The release workflow hands each setting in as an environment variable of the
same name as the repository variable or secret. The script says for each one
what is missing and what the release does without it. It never prints a value,
never writes a key to disk, and reads no setting that it is not given.

Usage: scripts/release/check-owner-settings.py <tag>
"""

from __future__ import annotations

import base64
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("license_keys", Path(__file__).with_name("check-license-keys.py"))
license_keys = importlib.util.module_from_spec(spec)
spec.loader.exec_module(license_keys)

# name, kind, whether the release fails without it, what it is for
SETTINGS = (
    ("TRSTCTL_LICENSE_KEYS_B64", "variable", True,
     "the vendor's license public keys, without which no license verifies"),
    ("AGENT_RELEASE_PUBLIC_KEY_B64", "variable", True, "the public half of the agent release key"),
    ("AGENT_RELEASE_PRIVATE_KEY", "secret", True, "the key that signs the agent builds for upgrades"),
    ("DOCKERHUB_TOKEN", "secret", False, "without it the images are not mirrored to Docker Hub"),
    ("DOCKERHUB_USERNAME", "secret", False, "the account of DOCKERHUB_TOKEN"),
    ("TERRAFORM_GPG_PRIVATE_KEY", "secret of environment terraform-registry-signing", False,
     "without it the Terraform Registry cannot take the provider"),
    ("PYPI_API_TOKEN", "secret of environment pypi-publishing", False,
     "without it the Python SDK is not uploaded to PyPI"),
    ("WINDOWS_CODESIGN_URL", "variable", False, "without it the release has no Windows agent downloads"),
)


def public_key_der(pem: bytes) -> bytes | None:
    """The DER bytes of a PEM public key, or None."""
    found = re.search(rb"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", pem, re.S)
    try:
        return base64.b64decode(b"".join(found.group(1).split()), validate=True) if found else None
    except ValueError:
        return None


def agent_key_findings(public_b64: str, private_pem: str) -> list[str]:
    try:
        public = base64.b64decode(public_b64, validate=True)
    except ValueError:
        return ["AGENT_RELEASE_PUBLIC_KEY_B64 is not base64"]
    der = public_key_der(public)
    if der is None or len(der) != len(license_keys.ED25519_PREFIX) + 32 or not der.startswith(license_keys.ED25519_PREFIX):
        return ["AGENT_RELEASE_PUBLIC_KEY_B64 is not an Ed25519 public key in PEM form"]
    body = base64.b64encode(der).decode()
    if subprocess.run(["git", "-C", str(ROOT), "grep", "-qF", "--", body], check=False).returncode == 0:
        return ["AGENT_RELEASE_PUBLIC_KEY_B64 is a key of this repository, whose private half anybody can read"]
    # The private key goes to openssl through a pipe.
    derived = subprocess.run(["openssl", "pkey", "-pubout"], input=private_pem.encode(), capture_output=True, check=False)
    if derived.returncode != 0:
        return ["AGENT_RELEASE_PRIVATE_KEY is not a private key that openssl reads"]
    if public_key_der(derived.stdout) != der:
        return ["AGENT_RELEASE_PRIVATE_KEY does not belong to AGENT_RELEASE_PUBLIC_KEY_B64"]
    return []


def findings(env: dict[str, str]) -> tuple[list[str], list[str]]:
    """What stops the release, and what it goes without."""
    stop, without = [], []
    for name, kind, required, purpose in SETTINGS:
        if env.get(name):
            continue
        if required:
            stop.append(f"set the {kind} {name}: {purpose}")
        else:
            without.append(f"the {kind} {name} is not set: {purpose}")
    if env.get("TRSTCTL_LICENSE_KEYS_B64"):
        try:
            license_keys.keys(env["TRSTCTL_LICENSE_KEYS_B64"])
        except ValueError as err:
            stop.append(str(err).replace("LICENSE_KEYS_B64", "TRSTCTL_LICENSE_KEYS_B64", 1))
    if env.get("AGENT_RELEASE_PUBLIC_KEY_B64") and env.get("AGENT_RELEASE_PRIVATE_KEY"):
        stop += agent_key_findings(env["AGENT_RELEASE_PUBLIC_KEY_B64"], env["AGENT_RELEASE_PRIVATE_KEY"])
    if bool(env.get("DOCKERHUB_TOKEN")) != bool(env.get("DOCKERHUB_USERNAME")):
        stop.append("set both secrets DOCKERHUB_TOKEN and DOCKERHUB_USERNAME, or neither")
    url = env.get("WINDOWS_CODESIGN_URL")
    if url and not url.startswith("https://"):
        stop.append("the variable WINDOWS_CODESIGN_URL must be an https address")
    return stop, without


def main() -> int:
    if len(sys.argv) != 2 or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?", sys.argv[1]):
        print("usage: check-owner-settings.py <vX.Y.Z>", file=sys.stderr)
        return 2
    stop, without = findings(dict(os.environ))
    actions = bool(os.environ.get("GITHUB_ACTIONS"))
    for line in without:
        print(f"::notice::{line}" if actions else f"note: {line}")
    for line in stop:
        print(f"::error::{line}" if actions else f"owner settings: {line}")
    if stop:
        print("The page for maintainers says how to set each one: docs/releasing.md.")
        return 1
    print("owner settings: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
