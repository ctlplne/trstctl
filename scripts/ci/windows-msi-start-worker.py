# SPDX-License-Identifier: BUSL-1.1
"""Start the supervised installer without inheriting the Actions step's handles."""

import os
from pathlib import Path
import subprocess
import sys


if __name__ == "__main__":
    evidence = Path(sys.argv[1])
    # Actions drains the foreground shell's output before granting the next
    # phase. Restrict inherited handles to the worker's own file and null input.
    with (evidence / "worker-console.log").open("xb") as log:
        worker = subprocess.Popen(
            sys.argv[2:],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    (evidence / "worker-pid.txt").write_text(str(worker.pid), encoding="ascii")
