#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearse the standalone build's actual SBOM and checksum step, offline."""

from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile
from textwrap import dedent

repo = Path(__file__).resolve().parents[2]
workflow = (repo / ".github/workflows/release.yml").read_text()
job = workflow.split("  standalone-build:\n", 1)[1].split("  standalone-upload:\n", 1)[0]
step = job.split("      - name: Check the inventory and checksum the downloadable files\n", 1)[1]
script = dedent(step.split("        run: |\n", 1)[1].split("\n      - ", 1)[0])
assert "PLATFORM: $" + "{{ matrix.platform }}" in step.split("        run:", 1)[0]
assert "BUNDLE_COMMIT: $" + "{{ steps.bundle.outputs.commit }}" in step.split("        run:", 1)[0]
assert 'echo "commit=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"' in job
assert script.index("standalone-inventory.py") < script.index("shasum -a 256")

programs = ["trstctl", "trstctl-agent", "trstctl-cli", "trstctl-signer"]
bundle = runpy.run_path(str(repo / "scripts/release/standalone-bundle.py"))
commit = "abc01234" * 5
tag = "v1.2.3-beta.1"
platforms = re.findall(r" - platform: ([a-z0-9_]+)", job)
assert set(platforms) == {"darwin_arm64", "darwin_amd64", "linux_amd64", "linux_arm64"}


def library(name, version, digest, program, ref):
    props = {"syft:package:type": "go-module", "syft:location:0:path": "/" + program,
             "syft:metadata:goCompiledVersion": "go1.26.12"}
    if digest:
        props["syft:metadata:h1Digest"] = digest
    return {"type": "library", "name": name, "version": version, "bom-ref": ref,
            "properties": [{"name": k, "value": v} for k, v in props.items()]}


def run(platform, fault="", *, relative=False):
    prefix = f"trstctl_{tag[1:]}_{platform}"
    directory = "/tmp/runner/standalone-inventory"
    prefix_dir = "" if relative else directory
    arch = platform.split("_")[1]
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        archive = stage / f"{prefix}.tar.gz"
        sbom = stage / f"{prefix}.cdx.json"
        sums = stage / f"{prefix}_SHA256SUMS"
        root = {"name": directory, "type": "file", "bom-ref": "source"}
        # The tiny fixtures carry platform headers and program names, not machine
        # code. Only the metadata reader is simulated. The release step is real.
        go = stage / "go"
        go.write_text("""#!/bin/sh
set -eu
[ "$#" = 4 ] && [ "$1 $2 $3" = "version -m -json" ] || exit 1
program=$(tail -c +21 "$4")
cat "build-$program.json"
""")
        go.chmod(0o700)
        lib = library("example.org/dependency", "v1.0.2", "h1:abc", "trstctl", "lib")
        components = [lib]
        with tarfile.open(archive, "w:gz") as tar:
            # Use the packager's real file list. A new payload must also pass the
            # independent checks in the release job before it can be signed.
            for name in bundle["EXAMPLE"]:
                data = (bundle["EXAMPLE_SOURCE"] / Path(name).name).read_bytes()
                entry = tarfile.TarInfo(name)
                entry.mode = 0o644
                if name.endswith(".wasm"):
                    if fault == "missing example":
                        continue
                    if fault == "altered example":
                        data = bytes([data[0] ^ 1]) + data[1:]
                    if fault == "executable example":
                        entry.mode = 0o755
                    if fault == "linked example":
                        entry.type, entry.linkname, data = tarfile.SYMTYPE, "trstctl", b""
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
                if name.endswith(".wasm") and fault in ("duplicate example", "extra example"):
                    if fault == "extra example":
                        entry.name = "connector-example/extra.wasm"
                    tar.addfile(entry, io.BytesIO(data))
            for name in () if fault == "no license files" else ("LICENSE", "NOTICE", "SOURCE.txt", "THIRD_PARTY_NOTICES.txt"):
                entry = tarfile.TarInfo("licenses/" + name)
                entry.size, entry.mode = len(name), 0o644
                tar.addfile(entry, io.BytesIO(name.encode()))
            for name in programs:
                binary_arch = "arm64" if fault == "mislabeled archive" else arch
                if platform.startswith("linux"):
                    header = b"\x7fELF\x02\x01" + bytes(12) + {"amd64": b"\x3e\x00", "arm64": b"\xb7\x00"}[binary_arch]
                else:
                    header = b"\xcf\xfa\xed\xfe" + {"amd64": b"\x07", "arm64": b"\x0c"}[binary_arch] + b"\x00\x00\x01"
                data = header.ljust(20, b"\x00") + name.encode()
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = len(data), 0o755
                tar.addfile(entry, io.BytesIO(data))
                build = {"Path": "trstctl.com/trstctl/cmd/" + name, "GoVersion": "go1.26.12",
                         "Main": {"Path": "trstctl.com/trstctl"}, "Deps": [],
                         "Settings": [{"Key": "GOOS", "Value": platform.split("_")[0]},
                                      {"Key": "GOARCH", "Value": arch}]}
                if name == "trstctl":
                    build["Deps"] = [
                        {"Path": lib["name"], "Version": lib["version"], "Sum": "h1:abc"},
                        {"Path": "example.org/fork", "Version": "v2.0.0",
                         "Replace": {"Path": "./local/fork", "Version": "(devel)"}},
                        {"Path": "example.org/old", "Version": "v1.0.0",
                         "Replace": {"Path": "example.org/new", "Version": "v1.1.0", "Sum": "h1:def"}},
                    ]
                    if fault == "wrong command":
                        build["Path"] += "-cli"
                (stage / f"build-{name}.json").write_text(json.dumps(build))
                components.extend([
                    {"type": "file", "name": f"{prefix_dir}/{name}", "bom-ref": name,
                     "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]},
                    {"type": "library", "name": "trstctl.com/trstctl", "version": "UNKNOWN",
                     "bom-ref": "module-" + name, "properties": [
                         {"name": "syft:location:0:path", "value": "/" + name},
                         {"name": "syft:metadata:architecture", "value": arch},
                     ]},
                ])
        modules = [library("stdlib", "go1.26.12", "", name, "go-" + name) for name in programs]
        fork = library("example.org/fork", "UNKNOWN", "", "trstctl", "fork")
        replacement = library("example.org/new", "v1.1.0", "h1:def", "trstctl", "replacement")
        edges = [{"ref": "source", "dependsOn": ["lib"]}]
        if fault == "wrong binary":
            components[1]["hashes"][0]["content"] = "0" * 64
        elif fault == "wrong architecture":
            components[2]["properties"][1]["value"] = "amd64" if arch == "arm64" else "arm64"
        elif fault == "missing module":
            components.pop()
        elif fault == "duplicate file":
            components.append(components[1])
        elif fault == "mixed file paths":
            components[1]["name"] = "/trstctl"
        elif fault == "foreign directory":
            components[1]["name"] = "/elsewhere/trstctl"
        elif fault == "unexpected nested path":
            components[1]["name"] = directory + "/extra/trstctl"
        elif fault == "wrong source":
            root["name"] = "/tmp/different-scan"
        elif fault == "wrong version":
            components[2]["version"] = "v1.0.0"
        elif fault == "no dependencies":
            components.remove(lib)
        elif fault == "omit dependency":
            components.remove(lib)
            edges.clear()
        elif fault == "dependency version":
            lib["version"] = "v1.1.0"
        elif fault == "dependency location":
            lib["properties"][1]["value"] = "/trstctl-cli"
        elif fault == "dependency checksum":
            lib["properties"][-1]["value"] = "h1:wrong"
        elif fault == "duplicate dependency":
            components.append(dict(lib, **{"bom-ref": "duplicate"}))
        elif fault == "upstream instead of replacement":
            fork["version"] = "v2.0.0"
        elif fault == "old module instead of replacement":
            replacement["name"] = "example.org/old"
        elif fault == "missing stdlib":
            modules.pop()
        elif fault == "repeated checksum":
            lib["properties"].insert(0, {"name": "syft:metadata:h1Digest", "value": "h1:wrong"})
        elif fault == "missing reader":
            go.write_text("#!/bin/sh\nexit 1\n")
        elif fault == "wrong stdlib":
            modules[0]["version"] = "go1.2.3"
        elif fault == "unknown module":
            components.append(library("example.org/unlinked", "v1.0.1", "h1:z", "trstctl", "extra"))
        if fault != "no dependencies":
            components.extend([fork, replacement, *modules])
        libraries = deepcopy([c for c in components if c["type"] == "library" and c["name"] != "trstctl.com/trstctl"])
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                    "metadata": {"component": root}, "components": components,
                                    "dependencies": edges}))
        original = sbom.read_bytes()
        env = dict(os.environ, PATH=str(stage) + os.pathsep + os.environ["PATH"],
                   GITHUB_WORKSPACE=str(repo), PREFIX=prefix, PLATFORM=platform,
                   GITHUB_REF_NAME="v1.2.4" if fault == "wrong tag" else tag,
                   BUNDLE_COMMIT="HEAD" if fault == "invalid commit" else commit)
        result = subprocess.run(["bash", "-c", script], cwd=stage, env=env, capture_output=True, text=True)
        if fault:
            assert result.returncode and not sums.exists() and original == sbom.read_bytes(), fault
            return
        assert result.returncode == 0, result.stderr
        doc = json.loads(sbom.read_text())
        actual = doc["metadata"]["component"]
        assert (actual["type"], actual["name"], actual["version"]) == ("application", "trstctl", tag)
        assert actual["bom-ref"] == "source" and doc["dependencies"] == edges
        assert actual["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(archive.read_bytes()).hexdigest()}]
        facts = {p["name"]: p["value"] for p in actual["properties"]}
        assert facts == {"trstctl:platform": platform, "trstctl:commit": commit, "trstctl:archive": archive.name}
        assert libraries == [c for c in doc["components"] if c["type"] == "library" and c["name"] != "trstctl.com/trstctl"]
        assert lib in doc["components"] and directory not in sbom.read_text()
        assert [c["version"] for c in doc["components"] if c["name"] == "trstctl.com/trstctl"] == [tag] * 4
        assert sums.read_text().splitlines() == [
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in (archive, sbom)
        ]


for target in platforms:
    run(target)
    run(target, relative=True)
for problem in ("wrong binary", "wrong architecture", "missing module", "duplicate file",
                "wrong source", "wrong version", "wrong tag", "no dependencies", "mislabeled archive", "invalid commit",
                "no license files", "missing example", "altered example", "executable example",
                "linked example", "duplicate example", "extra example"):
    run("linux_amd64", problem)
for problem in ("omit dependency", "dependency version", "dependency location", "dependency checksum",
                "duplicate dependency", "upstream instead of replacement", "old module instead of replacement",
                "missing stdlib", "repeated checksum", "unknown module", "wrong command",
                "missing reader", "wrong stdlib", "mixed file paths", "foreign directory", "unexpected nested path"):
    run("darwin_arm64", problem)
print("Standalone SBOM verified for two Syft path formats on four release platforms and 32 rejected inputs.")
