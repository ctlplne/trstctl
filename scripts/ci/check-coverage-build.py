# SPDX-License-Identifier: BUSL-1.1
"""Compare the hosted coverage build to the test entry points in the checkout."""
import os
from pathlib import Path
import re
import sys


def check(source, output):
    entries = set()
    declaration = re.compile(rb"^func\s+(Fuzz[A-Za-z0-9_]+)\s*\(", re.MULTILINE)
    for tree in ("internal", "ee"):
        for path in (source / tree).rglob("*_test.go"):
            package = path.parent.relative_to(source).as_posix()
            for function in declaration.findall(path.read_bytes()):
                name = re.sub(r"[/.-]", "_", package + "_" + function.decode("ascii"))
                if name in entries:
                    raise ValueError(f"two test entry points map to {name}")
                entries.add(name)
    if not entries:
        raise ValueError("the checkout contains no test entry points")
    missing = [
        name for name in sorted(entries)
        if not (output / name).is_file() or not os.access(output / name, os.X_OK)
    ]
    if missing:
        raise ValueError(f"{len(missing)} of {len(entries)} test programs missing: " + ", ".join(missing))
    parameters = output / "fuzzer-parameters.json"
    if not parameters.is_file() or not os.access(parameters, os.R_OK):
        raise ValueError("the Go parameter map is missing or unreadable")
    if os.access(parameters, os.X_OK):
        raise ValueError("the Go parameter map is marked executable")
    print(f"Verified {len(entries)} test programs against the source checkout")


if __name__ == "__main__":
    try:
        check(Path.cwd(), Path(sys.argv[1]))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
