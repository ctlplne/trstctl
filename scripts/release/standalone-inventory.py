#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Bind Syft's directory inventory to the exact standalone archive before signing."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

PROGRAMS = {"trstctl", "trstctl-agent", "trstctl-cli", "trstctl-signer"}
# Every archive carries these beside the programs; LICENSE.ee when they hold paid code.
LEGAL = {"licenses/LICENSE", "licenses/NOTICE", "licenses/SOURCE.txt", "licenses/THIRD_PARTY_NOTICES.txt"}
OPTIONAL_LEGAL = {"licenses/LICENSE.ee"}
EXAMPLE_SOURCE = Path(__file__).resolve().parents[2] / "examples" / "connector-module"
EXAMPLE = {f"connector-example/{name}" for name in (
    "example-appliance.manifest.json", "example-appliance.wasm", "main.go",
    "manifest.schema.json", "stand-in.py")}


def digest(stream, copy_to=None):
    hasher = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        hasher.update(chunk)
        if copy_to is not None:
            copy_to.write(chunk)
    return hasher.hexdigest()


def archive_hashes(archive, platform, builds=None):
    # The native build already ran each --version. Check that the archive and
    # the inventory still describe those programs on the requested platform.
    system, arch = platform.split("_")
    hashes = {}
    legal = set()
    examples = set()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name
            # Syft inventories the four native binaries. Bind the connector
            # example separately to the files in the checked-out release tag.
            if name in EXAMPLE:
                source = EXAMPLE_SOURCE / Path(name).name
                if (name in examples or not member.isfile() or member.mode != 0o644
                        or member.size == 0 or member.size != source.stat().st_size):
                    raise ValueError(f"Unexpected standalone archive member {name}")
                with tar.extractfile(member) as stream, source.open("rb") as expected:
                    if digest(stream) != digest(expected):
                        raise ValueError(f"Standalone example differs from source: {name}")
                examples.add(name)
                continue
            if name in LEGAL | OPTIONAL_LEGAL:
                if name in legal or not member.isfile() or member.mode != 0o644 or member.size == 0:
                    raise ValueError(f"Unexpected standalone archive member {name}")
                legal.add(name)
                continue
            if name not in PROGRAMS or name in hashes or not member.isfile() or not member.mode & 0o111:
                raise ValueError(f"Unexpected standalone archive member {name}")
            with tar.extractfile(member) as stream:
                header = stream.read(20)
                if system == "linux":
                    machine = {"amd64": 62, "arm64": 183}[arch]
                    matches = header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == machine
                else:
                    cpu = {"amd64": 0x01000007, "arm64": 0x0100000C}[arch]
                    matches = header[:4] == b"\xcf\xfa\xed\xfe" and int.from_bytes(header[4:8], "little") == cpu
                if len(header) != 20 or not matches:
                    raise ValueError(f"{name} does not match {platform}")
                stream.seek(0)
                if builds is None:
                    hashes[name] = digest(stream)
                    continue
                # Read build metadata from the same bytes we hash. Never execute
                # a member or open a filename supplied by the scanner.
                with tempfile.NamedTemporaryFile() as binary:
                    hashes[name] = digest(stream, binary)
                    binary.flush()
                    try:
                        result = subprocess.run(
                            ["go", "version", "-m", "-json", binary.name],
                            env=dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOWORK="off"),
                            capture_output=True, timeout=30, check=True)
                        builds["/" + name] = json.loads(result.stdout)
                    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as err:
                        raise ValueError(f"Cannot read Go build metadata for {name}") from err
    if hashes.keys() != PROGRAMS:
        raise ValueError("Incomplete standalone archive")
    if LEGAL - legal:
        raise ValueError(f"Standalone archive lacks {sorted(LEGAL - legal)}")
    if EXAMPLE - examples:
        raise ValueError(f"Standalone archive lacks {sorted(EXAMPLE - examples)}")
    return hashes


def linked_libraries(builds, platform):
    expected = {}
    for location, build in builds.items():
        settings = {s["Key"]: s["Value"] for s in build["Settings"]}
        if (build["Main"]["Path"] != "trstctl.com/trstctl"
                or build["Path"] != "trstctl.com/trstctl/cmd" + location
                or settings["GOOS"] + "_" + settings["GOARCH"] != platform):
            raise ValueError(f"Unexpected Go command or build target for {location}")
        compiler = build["GoVersion"]
        expected[location, "stdlib"] = (compiler, "", compiler)
        for dep in build["Deps"]:
            actual = dep.get("Replace") or dep
            if dep.get("Replace") and actual.get("Version") in (None, "", "(devel)"):
                # Syft identifies a local replacement by the requested module
                # name. There is no released version or module checksum.
                module, version, checksum = dep["Path"], "UNKNOWN", ""
            else:
                module, version, checksum = actual["Path"], actual.get("Version"), actual.get("Sum", "")
                if not version or not checksum.startswith("h1:"):
                    raise ValueError(f"Missing Go module identity for {location}: {module}")
            if (location, module) in expected:
                raise ValueError(f"Duplicate Go module for {location}: {module}")
            expected[location, module] = (version, checksum, compiler)
    return expected


def check_libraries(components, builds, platform):
    expected = linked_libraries(builds, platform)
    arch = platform.split("_")[1]
    identity_keys = {"syft:package:type", "syft:metadata:h1Digest",
                     "syft:metadata:architecture", "syft:metadata:goCompiledVersion"}
    for item in components:
        if item["type"] != "library" or item["name"] == "trstctl.com/trstctl":
            continue
        props = {}
        for field in item.get("properties", []):
            key = field["name"]
            if key in props and (key.startswith("syft:location:") or key in identity_keys):
                raise ValueError(f"Repeated library property {key}")
            props[key] = field["value"]
        if props.get("syft:package:type", "go-module") != "go-module":
            # Keep other ecosystems intact. They do not satisfy Go module evidence.
            continue
        locations = [v for k, v in props.items() if re.fullmatch(r"syft:location:[0-9]+:path", k)]
        if not locations or props.get("syft:metadata:architecture", arch) != arch:
            raise ValueError(f"Missing program or wrong architecture for {item['name']}")
        for location in locations:
            identity = expected.pop((location, item["name"]), None)
            version = item.get("version")
            observed = ("UNKNOWN" if version is None else version, props.get("syft:metadata:h1Digest", ""),
                        props.get("syft:metadata:goCompiledVersion"))
            if identity != observed:
                raise ValueError(f"Unexpected, duplicate or mismatched library for {location}: {item['name']}")
    if expected:
        location, module = next(iter(expected))
        raise ValueError(f"Missing library for {location}: {module}")


def bind(doc, archive, tag, platform, commit):
    root = doc["metadata"]["component"]
    directory = root["name"]
    if (doc["bomFormat"] != "CycloneDX" or root["type"] != "file"
            or Path(directory).name != "standalone-inventory"):
        raise ValueError("Expected the standalone CycloneDX directory inventory")
    refs = [item["bom-ref"] for item in [root, *doc["components"]]]
    if not all(refs) or len(set(refs)) != len(refs):
        raise ValueError("Missing or duplicate component reference")

    # Syft 1.42 uses the scanned directory as the file prefix. Version
    # 1.57 uses absolute paths inside that directory. Require one complete
    # set of four paths in the same format, then verify each binary hash.
    paths = [i["name"] for i in doc["components"] if i["type"] == "file"]
    if len(paths) != len(PROGRAMS) or not any(
            set(paths) == {f"{base}/{name}" for name in PROGRAMS}
            for base in (directory, "")):
        raise ValueError("Expected four files under one inventory root")

    builds = {}
    files = archive_hashes(archive, platform, builds)
    modules = {"/" + name for name in PROGRAMS}
    dependencies = 0
    for item in doc["components"]:
        if item["type"] == "file":
            name = Path(item["name"]).name
            hashes = [h["content"] for h in item["hashes"] if h["alg"] == "SHA-256"]
            if name not in files or hashes != [files[name]]:
                raise ValueError(f"Unexpected or mismatched file in inventory {name}")
            del files[name]
            item["name"] = name
        elif item["type"] == "library" and item["name"] == "trstctl.com/trstctl":
            props = {p["name"]: p["value"] for p in item["properties"]}
            location = props["syft:location:0:path"]
            if (location not in modules or props["syft:metadata:architecture"] != platform.split("_")[1]
                    or item.get("version") not in (None, "UNKNOWN", tag)):
                raise ValueError(f"Unexpected standalone module for {location}")
            modules.remove(location)
            item["version"] = tag
        elif item["type"] == "library":
            dependencies += 1
    if files or modules or not dependencies:
        raise ValueError("Inventory is missing programs, Go modules or dependencies")

    check_libraries(doc["components"], builds, platform)

    # Preserve bom-ref so every existing relationship still resolves.
    with archive.open("rb") as stream:
        root.update(type="application", name="trstctl", version=tag,
                    hashes=[{"alg": "SHA-256", "content": digest(stream)}],
                    properties=[{"name": "trstctl:archive", "value": archive.name},
                                {"name": "trstctl:platform", "value": platform},
                                {"name": "trstctl:commit", "value": commit}])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("platform", choices=("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"))
    parser.add_argument("commit")
    parser.add_argument("prefix")
    args = parser.parse_args()
    if (not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", args.tag)
            or not re.fullmatch(r"[0-9a-f]{40}", args.commit)
            or args.prefix != f"trstctl_{args.tag[1:]}_{args.platform}"):
        parser.error("Expected the exact release tag, build commit and archive prefix")
    path = Path(args.prefix + ".cdx.json")
    doc = json.loads(path.read_text(encoding="utf-8"))
    bind(doc, Path(args.prefix + ".tar.gz"), args.tag, args.platform, args.commit)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
