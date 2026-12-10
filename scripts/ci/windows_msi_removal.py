# SPDX-License-Identifier: BUSL-1.1
"""Verify removal using the Service Control Manager and the installed file."""

import json
import os
from pathlib import Path
import subprocess
import sys


ERROR_SERVICE_DOES_NOT_EXIST = 1060


def verify_removal(sc, service, installed_exe):
    # sc.exe can block in the SCM. Give the query its own deadline inside
    # the lifecycle watchdog. Its native exit code is independent of locale.
    query = subprocess.run(
        [sc, "query", service],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    if query.returncode == 0:
        raise RuntimeError(f"uninstall left Windows service {service} registered")
    if query.returncode != ERROR_SERVICE_DOES_NOT_EXIST:
        raise RuntimeError(f"SCM query for {service} failed with exit code {query.returncode}")

    try:
        installed_exe.lstat()
    except FileNotFoundError:
        return {"serviceQueryExitCode": query.returncode, "installedExecutableRemoved": True}
    raise RuntimeError(f"uninstall left {installed_exe} behind")


if __name__ == "__main__":
    sc = Path(os.environ["SystemRoot"]) / "System32" / "sc.exe"
    receipt = verify_removal(sc, sys.argv[1], Path(sys.argv[2]))
    Path(sys.argv[3]).write_text(json.dumps(receipt) + "\n", encoding="utf-8")
