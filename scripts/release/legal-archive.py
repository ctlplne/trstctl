#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Pack the license files that go beside a program that is downloaded as it is.

Usage: legal-archive.py <legal folder> <out.zip|out.tar.gz>

The same files give the same bytes: names are sorted and times are fixed.
"""

import gzip
import io
import sys
import tarfile
import zipfile
from pathlib import Path


def pack(folder: Path, destination: Path) -> None:
    files = sorted(folder.iterdir())
    if not files:
        raise SystemExit(f"no license files in {folder}")
    if destination.name.endswith(".zip"):
        with zipfile.ZipFile(destination, "w") as archive:
            for path in files:
                info = zipfile.ZipInfo("licenses/" + path.name, date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = 0o644 << 16
                archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        return
    with destination.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path in files:
                data = path.read_bytes()
                entry = tarfile.TarInfo("licenses/" + path.name)
                entry.size, entry.mode = len(data), 0o644
                archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    pack(Path(sys.argv[1]), Path(sys.argv[2]))
