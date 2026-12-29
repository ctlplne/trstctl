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

It also takes finished release files that were built with --test-key: the
archive, a Linux package and the images of the control plane, the HSM signer and
the HSM agent. Their programs are taken out of them and go through the same
cases; programs for Linux run in a container where the host cannot run them.

Usage: scripts/ci/license-rehearsal.py [--programs DIRECTORY --test-key PEM]
       [--work DIRECTORY]
       scripts/ci/license-rehearsal.py --test-key PEM [--archive TAR.GZ]...
       [--package DEB|RPM]... [--image control=REF] [--image signer-hsm=REF]
       [--image agent-hsm=REF]
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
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


LICENSE_TOOL: Path | None = None


def keytool(work: Path, *args: str) -> None:
    command = [str(LICENSE_TOOL)] if LICENSE_TOOL else ["go", "run", "./cmd/trstctl-license"]
    subprocess.run([*command, *args], cwd=ROOT, check=True, capture_output=True)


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


def signer_accepts(signer: Path, work: Path, license_file: Path | None, install: str) -> str:
    """What the signer says to key-store custody under an HSM or KMS."""
    args = [signer, "--socket", str(work / "signer.sock"), "--kms-provider", "aws",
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


def release_tools():
    spec = importlib.util.spec_from_file_location("manifest", ROOT / "scripts/release/artifact-manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def take(source: Path, names: tuple[str, ...], destination: Path) -> None:
    """Copy the named programs out of an opened release file."""
    destination.mkdir(parents=True)
    for name in names:
        found = [p for p in source.rglob(name) if p.is_file() and release_tools().programs(p.parent).count(p)]
        if len(found) != 1:
            raise SystemExit(f"expected one {name} in {source.name}, found {len(found)}")
        shutil.copyfile(found[0], destination / name)
        (destination / name).chmod(0o755)


def from_image(reference: str, name: str, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    container = subprocess.check_output(["docker", "create", reference, "/unused"], text=True).strip()
    try:
        subprocess.run(["docker", "cp", f"{container}:/usr/local/bin/{name}", str(destination / name)],
                       check=True, capture_output=True)
    finally:
        subprocess.run(["docker", "rm", container], stdout=subprocess.DEVNULL, check=True)
    (destination / name).chmod(0o755)


def runs_here(program: Path) -> bool:
    start = program.read_bytes()[:4]
    return start == b"\x7fELF" if sys.platform.startswith("linux") else start != b"\x7fELF"


def rehearse_set(work: Path, key: Path, bin_dir: Path, signer: Path | None, linux_tool: list[Path]) -> int:
    """Run all cases against one set of programs, here or in a Linux container."""
    args = ["--programs", str(bin_dir), "--test-key", str(key)]
    if signer:
        args += ["--signer", str(signer)]
    if runs_here(bin_dir / "trstctl"):
        return subprocess.run([sys.executable, str(Path(__file__).resolve()), *args]).returncode
    if not linux_tool:
        arch = subprocess.check_output(["docker", "version", "--format", "{{.Server.Arch}}"], text=True).strip()
        tool = work / "trstctl-license"
        subprocess.run(["go", "build", "-trimpath", "-o", str(tool), "./cmd/trstctl-license"], cwd=ROOT, check=True,
                       env=dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0"))
        linux_tool.append(tool)
    # The bundled database does not run as root and wants a user with a name.
    # The container sees the source and the throwaway key read-only.
    name = f"trstctl-license-rehearsal-{os.getpid()}"
    return subprocess.run([
        "docker", "run", "--rm", "--name", name, "--user", "nobody", "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-v", f"{ROOT / 'scripts'}:/src/scripts:ro", "-v", f"{work}:{work}:ro", "-v", f"{key.parent}:{key.parent}:ro",
        "-w", "/tmp", "python:3.12-slim", "python3", "/src/scripts/ci/license-rehearsal.py", *args,
        "--license-tool", str(linux_tool[0])]).returncode


def release_files(args) -> int:
    images = dict(item.split("=", 1) for item in args.image)
    if set(images) - {"control", "signer-hsm", "agent-hsm"} or ("signer-hsm" in images and "control" not in images):
        raise SystemExit("name images as control=, signer-hsm= (with control=) or agent-hsm=")
    manifest = release_tools()
    key = args.test_key.resolve()
    work = Path(tempfile.mkdtemp(prefix="trstctl-license-files-")).resolve()
    work.chmod(0o755)
    failed, linux_tool = [], []
    try:
        sets = []
        for number, path in enumerate([*args.archive, *args.package]):
            opened = work / f"opened{number}"
            manifest.unpack(path.resolve(), opened)
            take(opened, PROGRAMS, work / f"set{number}")
            sets.append((path.name, work / f"set{number}", None))
        if "control" in images:
            control = work / "control"
            for name in PROGRAMS:
                from_image(images["control"], name, control)
            sets.append(("control image", control, None))
            if "signer-hsm" in images:
                from_image(images["signer-hsm"], "trstctl-signer-hsm", work / "signer-hsm")
                sets.append(("control image with the HSM signer image", control,
                             work / "signer-hsm" / "trstctl-signer-hsm"))
        for label, bin_dir, signer in sets:
            print(f"== {label}", flush=True)
            if rehearse_set(work, key, bin_dir, signer, linux_tool):
                failed.append(label)
        if "agent-hsm" in images:
            # The HSM agent checks no license of its own: the control plane decides
            # whether an installation may use a token. There is no state to compare.
            answer = subprocess.run(["docker", "run", "--rm", images["agent-hsm"], "--version"],
                                    capture_output=True, text=True)
            print(f"== HSM agent image\n{answer.stdout.strip()}\n"
                  "it checks no license itself; the control plane's answer above decides")
            if answer.returncode:
                failed.append("HSM agent image")
        for label in failed:
            print("FAIL", label)
        print("license-rehearsal of release files:", "FAIL" if failed else "OK")
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--programs", type=Path, help="a folder with trstctl and trstctl-signer built with --test-key")
    parser.add_argument("--test-key", type=Path, help="the throwaway private key those programs trust")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--signer", type=Path, help="the signer to ask, when it is not beside the control plane")
    parser.add_argument("--license-tool", type=Path, help="a built trstctl-license, where there is no Go")
    parser.add_argument("--archive", action="append", default=[], type=Path, help="a standalone release archive")
    parser.add_argument("--package", action="append", default=[], type=Path, help="a control plane deb or rpm")
    parser.add_argument("--image", action="append", default=[], help="control=, signer-hsm= or agent-hsm=REFERENCE")
    args = parser.parse_args()
    global LICENSE_TOOL
    LICENSE_TOOL = args.license_tool.resolve() if args.license_tool else None
    if args.archive or args.package or args.image:
        if not args.test_key:
            parser.error("release files need --test-key, the throwaway key they were built with")
        return release_files(args)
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
        signer_program = args.signer.resolve() if args.signer else bin_dir / "trstctl-signer"
        run = work / "run"
        run.mkdir(mode=0o700, exist_ok=True)
        started, view = editions(run, bin_dir, None)
        if not started:
            log = run / "server.log"
            print(log.read_text(errors="replace")[-4000:] if log.is_file() else "no log")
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
            answer = signer_accepts(signer_program, work, file, install)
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
