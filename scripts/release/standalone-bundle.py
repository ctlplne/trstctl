#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Build the four standalone evaluation binaries and run them from the archive."""

import argparse
import gzip
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


PROGRAMS = ("trstctl", "trstctl-signer", "trstctl-agent", "trstctl-cli")
# What a connector module author starts from, beside the programs.
EXAMPLE_SOURCE = Path(__file__).resolve().parents[2] / "examples" / "connector-module"
EXAMPLE = tuple(f"connector-example/{name}" for name in (
    "example-appliance.manifest.json", "example-appliance.wasm", "main.go",
    "manifest.schema.json", "stand-in.py"))
# The license texts, third-party notices and source address of what is inside
# (tools/notices). LICENSE.ee is there when the programs hold paid code.
LEGAL = ("LICENSE", "LICENSE.ee", "NOTICE", "SOURCE.txt", "THIRD_PARTY_NOTICES.txt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("platform", choices=("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", args.tag):
        parser.error("use a version tag such as v1.2.3")
    goos, goarch = args.platform.split("_")
    native = subprocess.check_output(["go", "env", "GOHOSTOS", "GOHOSTARCH"], text=True).splitlines()
    if native != [goos, goarch]:
        parser.error(f"{args.platform} requires a native runner, got {'/'.join(native)}")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    date = subprocess.check_output(["git", "show", "-s", "--format=%cI", "HEAD"], text=True).strip()
    ldflags = (f"-s -w -buildid= -X trstctl.com/trstctl/internal/buildinfo.version={args.tag} "
               f"-X trstctl.com/trstctl/internal/buildinfo.commit={commit} "
               f"-X trstctl.com/trstctl/internal/buildinfo.date={date} "
               f"-X trstctl.com/trstctl/internal/license.builtinPubKeysB64={os.getenv('LICENSE_KEYS_B64', '')} "
               f"-X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64="
               f"{os.getenv('AGENT_RELEASE_PUBLIC_KEY_B64', '')}")
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / f"trstctl_{args.tag[1:]}_{args.platform}.tar.gz"
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp, "build")
        stage.mkdir()
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags,
                        "-o", str(stage), *(f"./cmd/{name}" for name in PROGRAMS)],
                       env=dict(os.environ, CGO_ENABLED="0", GOOS=goos, GOARCH=goarch), check=True)
        legal = Path(tmp, "licenses")
        subprocess.run([str(Path(__file__).resolve().parent / "legal-files.sh"), args.tag, str(legal), "--console",
                        *(str(stage / name) for name in PROGRAMS),
                        str(EXAMPLE_SOURCE / "example-appliance.wasm")], check=True)
        legal_names = [name for name in LEGAL if (legal / name).is_file()]
        with archive.open("wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for name in PROGRAMS:
                    exe = stage / name
                    entry = tarfile.TarInfo(name)
                    entry.mode, entry.size = 0o755, exe.stat().st_size
                    with exe.open("rb") as binary:
                        tar.addfile(entry, binary)
                for name in EXAMPLE:
                    source = EXAMPLE_SOURCE / Path(name).name
                    entry = tarfile.TarInfo(name)
                    entry.mode, entry.size = 0o644, source.stat().st_size
                    with source.open("rb") as handle:
                        tar.addfile(entry, handle)
                for name in legal_names:
                    entry = tarfile.TarInfo(f"licenses/{name}")
                    entry.mode, entry.size = 0o644, (legal / name).stat().st_size
                    with (legal / name).open("rb") as handle:
                        tar.addfile(entry, handle)
        extracted = Path(tmp, "install")
        with tarfile.open(archive) as tar:
            if tar.getnames() != list(PROGRAMS + EXAMPLE) + [f"licenses/{name}" for name in legal_names]:
                raise ValueError("unexpected standalone archive contents")
        extracted.mkdir()
        subprocess.run(["tar", "-xzf", archive, "-C", extracted], check=True)
        for name in PROGRAMS:
            version = subprocess.check_output([extracted / name, "--version"], text=True).strip()
            if not version.startswith(f"{name} {args.tag} (commit {commit}, built {date}, {goos}/{goarch}, "):
                raise ValueError(f"{name} did not report the requested release identity: {version}")
            print(version)
        if os.getenv("AGENT_RELEASE_PUBLIC_KEY_B64") and not subprocess.check_output(
                [extracted / "trstctl-agent", "upgrade-keys"], text=True).strip():
            raise ValueError("trstctl-agent does not trust the official agent release key")


if __name__ == "__main__":
    main()
