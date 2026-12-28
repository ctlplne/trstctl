#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Build the pinned SLSA verifier for the one platform absent upstream."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    version = "v0.1.2"
    module = "github.com/slsa-framework/verifier"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="",
               GOEXPERIMENT="", CGO_ENABLED="0", GOOS="darwin", GOARCH="amd64", GOAMD64="v1")
    compiler = subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip()
    if compiler != "go1.26.12":
        raise SystemExit(f"Intel verifier needs go1.26.12 for its pinned digest, found {compiler}")
    installer = Path(__file__).resolve().parents[1] / "install-standalone.sh"
    expected = subprocess.check_output(
        ["bash", installer, "--verifier-sha256", "darwin_amd64"], text=True
    ).strip()
    with tempfile.TemporaryDirectory(dir=out) as temp:
        stage = Path(temp)
        meta = json.loads(subprocess.check_output(
            ["go", "mod", "download", "-json", f"{module}@{version}"], env=env, cwd=stage
        ))
        if (meta["Path"], meta["Version"], meta["Sum"], meta["GoModSum"]) != (
            module, version, "h1:oaUWAVZF28LYAU9gTf+5zX03XCgaZkz1GjHejQxMxzo=",
            "h1:MFhg7jD/zZ1A6oLs6GmX5BaIQ5zpf+iHcMF/j+exYDM=",
        ):
            raise SystemExit("The upstream SLSA verifier module does not match its pinned source.")
        source = Path(meta["Dir"])
        binary = stage / f"slsa-verifier-{version}-darwin-amd64"
        subprocess.run([
            "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
            f"-ldflags=-s -w -buildid= -X {module}/internal/cmd.version={version}",
            "-o", binary, ".",
        ], cwd=source, env=env, check=True)
        if hashlib.sha256(binary.read_bytes()).hexdigest() != expected:
            raise SystemExit("The rebuilt Intel verifier differs from the installer's trust pin.")
        license_file = stage / f"slsa-verifier-{version}-LICENSE.txt"
        shutil.copyfile(source / "LICENSE", license_file)
        license_file.replace(out / license_file.name)
        # What is linked into the program, from its own build record.
        legal = stage / "legal"
        subprocess.run([Path(__file__).resolve().parent / "legal-files.sh", version, legal, binary], check=True)
        (legal / "THIRD_PARTY_NOTICES.txt").replace(out / f"slsa-verifier-{version}-THIRD_PARTY_NOTICES.txt")
        binary.replace(out / binary.name)


if __name__ == "__main__":
    main()
