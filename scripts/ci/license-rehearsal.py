#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearse the license states on programs built as a release builds them.

The script makes a throwaway vendor key, builds the standalone programs with its
public half baked in (or takes programs that were built that way), and starts the
control plane and the signer with each kind of license file: none, another key,
corrupt, another installation, not yet valid, valid, in the grace period and
past it. A valid license switches the paid features on; nothing else may. The
key never leaves the temporary directory, and it must never be used for a
release.

Usage: scripts/ci/license-rehearsal.py [--programs DIRECTORY --test-key PEM]
       [--work DIRECTORY]
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from core_tree import ROOT

sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util  # noqa: E402

spec = importlib.util.spec_from_file_location("locks", Path(__file__).with_name("paid-locks-removed.py"))
locks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(locks)

PROGRAMS = ("trstctl", "trstctl-signer")
FEATURES = ("ha_support", "byok", "governance", "enterprise_sso", "audit_compliance", "provider_plane", "metering",
            "white_label", "siloed_isolation")


def build(out: Path, public_key: Path) -> None:
    value = base64.b64encode(public_key.read_bytes()).decode()
    ldflags = f"-X trstctl.com/trstctl/internal/license.builtinPubKeysB64={value}"
    for name in PROGRAMS:
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags,
                        "-o", str(out / name), f"./cmd/{name}"], cwd=ROOT, check=True)


def keytool(work: Path, *args: str) -> None:
    subprocess.run(["go", "run", "./cmd/trstctl-license", *args], cwd=ROOT, check=True, capture_output=True)


def sign(work: Path, key: Path, install: str, name: str, issued: int, expires: int) -> Path:
    """A Provider license issued and expiring that many days from now."""
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = lambda days: (now + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    out = work / f"{name}.license"
    keytool(work, "sign", "--private-key", str(key), "--out", str(out), "--id", name, "--customer", "rehearsal",
            "--tier", "provider", "--managed-customer-band", "5", "--production-install-id", install,
            "--issued-at", stamp(issued), "--expires-at", stamp(expires))
    return out


def editions(run: Path, bin_dir: Path, license_file: Path | None) -> tuple[bool, dict]:
    """Start the control plane with the file; report whether it came up."""
    env = {"TRSTCTL_LICENSE_FILE": str(license_file)} if license_file else {}
    server = locks.Server(bin_dir, run, env)
    try:
        if not server.ready(180):
            return False, {}
        status, text = locks.request("GET", "/api/v1/editions", server.token(), None)
        if status != 200:
            raise SystemExit(f"editions answered {status}: {text[:300]}")
        return True, json.loads(text)
    finally:
        server.stop()


def signer_accepts(bin_dir: Path, work: Path, license_file: Path | None, install: str) -> str:
    """What the signer says to key-store custody under an HSM or KMS."""
    args = [bin_dir / "trstctl-signer", "--socket", str(work / "signer.sock"), "--kms-provider", "aws",
            "--kms-key-ref", "rehearsal", "--kms-wrap-command", "/bin/false"]
    if sys.platform == "darwin":
        args.append("--allow-insecure-dev-nonlinux")
    if license_file:
        args += ["--license", str(license_file), "--license-install-id", install]
    try:
        done = subprocess.run(args, cwd=work, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return "accepts it"
    if "require an active license" in done.stderr:
        return "needs a license"
    if "license:" in done.stderr:
        return "refuses the file"
    return "accepts it"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--programs", type=Path, help="a folder with trstctl and trstctl-signer built with --test-key")
    parser.add_argument("--test-key", type=Path, help="the throwaway private key those programs trust")
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    work = (args.work or Path(tempfile.mkdtemp(prefix="trstctl-license-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    work.chmod(0o700)
    try:
        key, public = work / "test.key", work / "test.pub"
        other, other_public = work / "other.key", work / "other.pub"
        keytool(work, "gen-key", "--private-key", str(other), "--public-key", str(other_public))
        if args.programs:
            bin_dir, key = args.programs.resolve(), args.test_key.resolve()
        else:
            keytool(work, "gen-key", "--private-key", str(key), "--public-key", str(public))
            bin_dir = work / "bin"
            bin_dir.mkdir(exist_ok=True)
            build(bin_dir, public)
        run = work / "run"
        run.mkdir(mode=0o700, exist_ok=True)
        started, view = editions(run, bin_dir, None)
        if not started:
            raise SystemExit("the control plane did not start without a license")
        install = view["install_id"]
        corrupt = work / "corrupt.license"
        corrupt.write_text('{"payload":"bm90IGEgbGljZW5zZQ==","signature":"AAAA"}')
        # name, file, starts, state, paid features on, signer's answer
        cases = [
            ("no license", None, True, "community", False, "needs a license"),
            ("another key", sign(work, other, install, "other-key", -1, 30), False, "", False, "refuses the file"),
            ("corrupt", corrupt, False, "", False, "refuses the file"),
            ("another installation", sign(work, key, "tci-" + "0" * 32, "other-install", -1, 30), False, "", False,
             "refuses the file"),
            # Read-only keeps what is already held: the signer opens a key store under
            # an HSM or KMS, so a lapsed installation is never locked out of its keys.
            ("not yet valid", sign(work, key, install, "future", 30, 60), True, "read_only", True,
             "accepts it"),
            ("valid", sign(work, key, install, "valid", -1, 30), True, "active", True, "accepts it"),
            ("grace", sign(work, key, install, "grace", -90, -5), True, "grace", True, "accepts it"),
            ("past grace", sign(work, key, install, "expired", -200, -60), True, "read_only", True,
             "accepts it"),
        ]
        failures = []
        for name, file, starts, state, on, signer in cases:
            started, view = editions(run, bin_dir, file)
            enabled = sorted(f["name"] for f in view.get("features", []) if f["licensed"] and f["name"] in FEATURES)
            modes = sorted({f["mode"] for f in view.get("features", []) if f["licensed"] and f["name"] in FEATURES})
            answer = signer_accepts(bin_dir, work, file, install)
            print(f"{name:22} control plane: {'runs' if started else 'refuses to start':16} "
                  f"state={view.get('state', '-'):9} paid={len(enabled)} modes={','.join(modes) or '-':9} signer: {answer}")
            if started != starts or (starts and (view["state"] != state or bool(enabled) != on)):
                failures.append(f"{name}: control plane gave started={started} state={view.get('state')} paid={enabled}")
            if state == "read_only" and modes != ["read_only"]:
                failures.append(f"{name}: paid features are not read-only: {modes}")
            if answer != signer:
                failures.append(f"{name}: the signer answered {answer!r}, not {signer!r}")
        for failure in failures:
            print("FAIL", failure)
        print("license-rehearsal:", "FAIL" if failures else "OK")
        return 1 if failures else 0
    finally:
        if not args.work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
