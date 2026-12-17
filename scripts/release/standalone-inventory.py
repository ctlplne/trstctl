#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Bind Syft's directory inventory to the exact standalone archive before signing."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

PROGRAMS = {"trstctl", "trstctl-agent", "trstctl-cli", "trstctl-signer"}


def digest(stream):
    hasher = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        hasher.update(chunk)
    return hasher.hexdigest()


def archive_hashes(archive, platform):
    # The native build already ran each --version. Check that the archive and
    # the inventory still describe those programs on the requested platform.
    system, arch = platform.split("_")
    hashes = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name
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
                hashes[name] = digest(stream)
    if hashes.keys() != PROGRAMS:
        raise ValueError("Incomplete standalone archive")
    return hashes


def bind(doc, archive, tag, platform, commit):
    root = doc["metadata"]["component"]
    directory = root["name"]
    if (doc["bomFormat"] != "CycloneDX" or root["type"] != "file"
            or Path(directory).name != "standalone-inventory"):
        raise ValueError("Expected the standalone CycloneDX directory inventory")
    refs = [item["bom-ref"] for item in [root, *doc["components"]]]
    if not all(refs) or len(set(refs)) != len(refs):
        raise ValueError("Missing or duplicate component reference")

    files = archive_hashes(archive, platform)
    modules = {"/" + name for name in PROGRAMS}
    dependencies = 0
    for item in doc["components"]:
        if item["type"] == "file":
            name = Path(item["name"]).name
            hashes = [h["content"] for h in item["hashes"] if h["alg"] == "SHA-256"]
            if item["name"] != f"{directory}/{name}" or name not in files or hashes != [files[name]]:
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
