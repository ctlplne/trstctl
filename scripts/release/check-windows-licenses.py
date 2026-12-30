#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Verify the Windows agent's license ZIP against the extracted MSI."""

from pathlib import Path
import stat
import sys
import zipfile


def check(extracted: Path, archive: Path) -> None:
    folders = list(extracted.rglob("trstctl/licenses"))
    if len(folders) != 1 or folders[0].is_symlink() or not folders[0].is_dir():
        raise SystemExit("Expected exactly one trstctl/licenses directory in the MSI")
    installed = {"licenses/" + p.name: p for p in folders[0].iterdir()}
    required = {"licenses/LICENSE", "licenses/NOTICE", "licenses/SOURCE.txt", "licenses/THIRD_PARTY_NOTICES.txt"}
    if not required <= installed.keys() <= required | {"licenses/LICENSE.ee"}:
        raise SystemExit("Missing or unexpected license files in the MSI")

    with zipfile.ZipFile(archive) as bundle:
        # Comparing sorted lists also rejects duplicates. Never extract ZIP paths.
        if sorted(bundle.namelist()) != sorted(installed):
            raise SystemExit("The license ZIP and MSI must list exactly the same files once each")
        for entry in bundle.infolist():
            path = installed[entry.filename]
            # legal-archive.py sets permission bits only. Reject links and other
            # non-regular members, including DOS directories and normalized names.
            if (entry.orig_filename != entry.filename or entry.external_attr & 0x10
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                    or path.is_symlink() or not path.is_file()):
                raise SystemExit(f"Expected a regular license file for {entry.filename}")
            if (entry.file_size == 0 or entry.file_size != path.stat().st_size
                    or bundle.read(entry) != path.read_bytes()):
                raise SystemExit(f"Empty or mismatched license file for {entry.filename}")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
