#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearse the standalone build's actual SBOM and checksum step, offline."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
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
commit = "abc01234" * 5
tag = "v1.2.3-beta.1"
platforms = re.findall(r" - platform: ([a-z0-9_]+)", job)
assert set(platforms) == {"darwin_arm64", "darwin_amd64", "linux_amd64", "linux_arm64"}


def run(platform, fault=""):
    prefix = f"trstctl_{tag[1:]}_{platform}"
    directory = "/tmp/runner/standalone-inventory"
    arch = platform.split("_")[1]
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        archive = stage / f"{prefix}.tar.gz"
        sbom = stage / f"{prefix}.cdx.json"
        sums = stage / f"{prefix}_SHA256SUMS"
        root = {"name": directory, "type": "file", "bom-ref": "source"}
        lib = {"type": "library", "name": "example.org/dependency", "version": "1.0.2", "bom-ref": "lib"}
        components = [lib]
        with tarfile.open(archive, "w:gz") as tar:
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
                components.extend([
                    {"type": "file", "name": f"{directory}/{name}", "bom-ref": name,
                     "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]},
                    {"type": "library", "name": "trstctl.com/trstctl", "version": "UNKNOWN",
                     "bom-ref": "module-" + name, "properties": [
                         {"name": "syft:location:0:path", "value": "/" + name},
                         {"name": "syft:metadata:architecture", "value": arch},
                     ]},
                ])
        edges = [{"ref": "source", "dependsOn": ["lib"]}]
        if fault == "wrong binary":
            components[1]["hashes"][0]["content"] = "0" * 64
        elif fault == "wrong architecture":
            components[2]["properties"][1]["value"] = "amd64" if arch == "arm64" else "arm64"
        elif fault == "missing module":
            components.pop()
        elif fault == "duplicate file":
            components.append(components[1])
        elif fault == "wrong source":
            root["name"] = "/tmp/different-scan"
        elif fault == "wrong version":
            components[2]["version"] = "v1.0.0"
        elif fault == "no dependencies":
            components.remove(lib)
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                    "metadata": {"component": root}, "components": components,
                                    "dependencies": edges}))
        original = sbom.read_bytes()
        env = dict(os.environ, GITHUB_WORKSPACE=str(repo), PREFIX=prefix, PLATFORM=platform,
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
        assert lib in doc["components"] and directory not in sbom.read_text()
        assert [c["version"] for c in doc["components"] if c["name"] == "trstctl.com/trstctl"] == [tag] * 4
        assert sums.read_text().splitlines() == [
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in (archive, sbom)
        ]


for target in platforms:
    run(target)
for problem in ("wrong binary", "wrong architecture", "missing module", "duplicate file",
                "wrong source", "wrong version", "wrong tag", "no dependencies", "mislabeled archive", "invalid commit"):
    run("linux_amd64", problem)
print("Standalone SBOM verified for four release platforms and ten rejected inputs.")
