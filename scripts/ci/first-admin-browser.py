#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Exercise clean first-admin installs on a Linux runner using the release WebKit check."""

import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CHECKS = runpy.run_path(str(ROOT / "scripts/release/check-public-installers.py"))
run = CHECKS["run"]


def candidate(work, archive, test_key):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    programs = work / "bin"
    programs.mkdir()
    with tarfile.open(archive, "r:gz") as bundle:
        for name in ("trstctl", "trstctl-signer"):
            member = bundle.getmember(name)
            if not member.isfile():
                raise ValueError(f"expected a regular file for {name}")
            with bundle.extractfile(member) as source, (programs / name).open("xb") as target:
                shutil.copyfileobj(source, target)
            (programs / name).chmod(0o700)

    # Keep the browser and the synthetic key separate. Only the test build
    # trusts the public half of this job's key. Each install gets a new database.
    client = {"PATH": os.environ["PATH"], "HOME": str(work)}
    run(["docker", "pull", "--quiet", CHECKS["BROWSER"]], client, work, timeout=240)
    for tier, mode in (("community", "off"), ("enterprise", "enabled")):
        home = work / tier
        app = home / ".local/share/trstctl"
        evaluation = app / "evaluation"
        evaluation.mkdir(parents=True)
        (app / "bin").symlink_to(programs)
        binary = app / "bin/trstctl"
        server = dict(client, HOME=str(home), TRSTCTL_SERVER_ADDR="127.0.0.1:8443",
                      TRSTCTL_AGENT_CHANNEL_ADDR="127.0.0.1:9443", TRSTCTL_BUNDLED_PG_CACHE_ROOT=str(evaluation))
        cache = Path(tempfile.gettempdir()) / "trstctl-pg-bin"
        if cache.is_dir():
            server["TRSTCTL_BUNDLED_PG_ARCHIVE_DIR"] = str(cache)
        if tier == "enterprise":
            install = run([binary, "license", "install-id"], server, evaluation, timeout=180).decode().strip()
            if not re.fullmatch("tci-[0-9a-f]{32}", install):
                raise ValueError("expected an installation ID for the test license")
            license_file = home / "browser.license"
            expiry = datetime.now(timezone.utc) + timedelta(hours=1)
            run(["go", "run", "./cmd/trstctl-license", "sign", "--private-key", test_key,
                 "--out", license_file, "--id", "first-admin", "--customer", "browser rehearsal",
                 "--tier", "enterprise", "--production-install-id", install,
                 "--expires-at", expiry.strftime("%Y-%m-%dT%H:%M:%SZ")], os.environ, ROOT, timeout=180)
            server["TRSTCTL_LICENSE_FILE"] = str(license_file)

        print(f"Testing staged {tier} first administrator at {commit}", flush=True)
        with CHECKS["standalone"]([binary], server, home, "v0.0.0", commit, staged=True) as materials:
            CHECKS["first_certificate"](client, home, *materials, ROOT / "web/node_modules", schedule_mode=mode)
        print(f"{tier} passed first issuance, import, schedule checks ({mode}) and returning sign-in", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-baseline", action="store_true", help="Check the published v0.7.8 installers")
    parser.add_argument("--archive", type=Path, help="standalone archive built by license-release-rehearsal.sh")
    parser.add_argument("--test-key", type=Path, help="throwaway key from the same rehearsal")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="trstctl-first-admin-") as directory:
        work = Path(directory)
        if args.public_baseline:
            if args.archive or args.test_key:
                parser.error("the public baseline takes no staged files")
            CHECKS["verify"]("ctlplne/trstctl", "v0.7.8", "b9ad56d70c9c66c04b76086f8c91ed8a00230855", work)
        else:
            if not args.archive or not args.test_key:
                parser.error("the staged check needs both --archive and --test-key")
            candidate(work, args.archive, args.test_key.resolve())


if __name__ == "__main__":
    main()
