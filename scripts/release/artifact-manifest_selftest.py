#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The table of release files refuses what a release must not hold.

It also checks which packages of an image os-sources.py takes the source of.
"""

import importlib.util
import io
import subprocess
import tarfile
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), here / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest, sources = load("artifact-manifest"), load("os-sources")


def packed(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, body in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            tar.addfile(entry, io.BytesIO(body))


with tempfile.TemporaryDirectory() as tmp:
    legal, release = Path(tmp, "legal"), Path(tmp, "release")
    release.mkdir()
    subprocess.run([str(here / "legal-files.sh"), "v9.9.9", str(legal), "--client", "--source-only"],
                   check=True, capture_output=True)
    good = {f"licenses/{p.name}": p.read_bytes() for p in legal.iterdir()}

    def findings(name: str, files: dict[str, bytes]) -> list[str]:
        for old in release.iterdir():
            old.unlink()
        if name.endswith(".tar.gz"):
            packed(release / name, files)
        else:
            (release / name).write_bytes(files["body"])
        _, found = manifest.manifest(release, [], "")
        return list(found)

    action = "trstctl-github-action-v9.9.9.tar.gz"
    assert findings(action, good) == [], findings(action, good)
    # The filename, not SOURCE.txt's self-report, fixes the expected release.
    # A self-consistent wrong version/source-archive pair must still be refused.
    source_key = "licenses/SOURCE.txt"
    source = good[source_key]
    assert source.count(b"Version: v9.9.9\n") == 1
    wrong_release = source.replace(b"v9.9.9", b"v9.9.8").replace(
        b"trstctl_9.9.9_source.tar.gz", b"trstctl_9.9.8_source.tar.gz")
    for bad_source in (wrong_release,
                       source.replace(b"Version: v9.9.9\n", b""),
                       source + b"Version: v9.9.9\n"):
        found = findings(action, {**good, source_key: bad_source})
        assert any("SOURCE.txt version differs from the artifact filename" in line
                   for line in found), found
    found = findings("trstctl-github-action-v9.9.8.tar.gz", good)
    assert any("SOURCE.txt version differs from the artifact filename" in line
               for line in found), found
    # Both producer spellings are permitted only for the same filename version;
    # the exact complete source text is still compared by tools/notices.
    bare_version = source.replace(b"v9.9.9", b"9.9.9")
    assert findings(action, {**good, source_key: bare_version}) == []
    for files, expected in (
            ({"action.yml": b"x"}, "holds no license files"),
            ({**good, "ee/code.go": b"package ee\n"}, "paid code"),
            ({**good, "x.go": b"// SPDX-License-Identifier: LicenseRef-trstctl-EE\n"}, "paid code"),
            ({**good, "licenses/LICENSE.ee": b"terms"}, "does not belong"),
            ({**good, "licenses/LICENSE": (root / "LICENSE").read_bytes()}, "differs from"),
    ):
        found = findings(action, files)
        assert any(expected in line for line in found), (expected, found)
    assert any("no known kind" in line for line in findings("surprise.bin", {"body": b"x"}))
    assert any("not in the release" in line for line in findings("SHA256SUMS", {"body": b"0" * 64 + b"  gone\n"}))

# An official agent has one Enterprise package, including in the archives
# used for fleet upgrades. It must carry the exact terms for that package.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    agent = directory / "trstctl-agent"
    terms = directory / "licenses/LICENSE.ee"
    terms.parent.mkdir()
    terms.write_bytes((root / "ee/LICENSE").read_bytes())
    compiled = b"\x7fELF" + manifest.EE_PACKAGE + b"appliancehsm/device"
    expected = compiled + b".Relay\x00" + compiled + b"/relay.go\x00"
    agent.write_bytes(expected)

    def issues(kind):
        found = manifest.Findings()
        manifest.paid_findings("fixture", kind, directory, found)
        return list(found)

    for filename in ("trstctl-agent_9.9.9_linux_amd64.tar.gz", "trstctl-agent_9.9.9_arm64.deb",
                     "trstctl-agent-9.9.9-1.aarch64.rpm", "trstctl-agent_9.9.9_darwin_universal.pkg",
                     "trstctl-agent-releases_9.9.9.tar.gz", "trstctl-agent.msi"):
        assert manifest.classify(filename)[0] == "agent", filename
    assert not issues("agent"), issues("agent")
    assert issues("nopaid") and issues("client") and issues("agent-terms")
    for bad in (b"\x7fELFcore only", compiled + b"other.Relay", compiled + b"/child.Relay",
                expected + manifest.EE_PACKAGE + b"agenthsm.Driver"):
        agent.write_bytes(bad)
        assert issues("agent"), bad
    agent.write_bytes(expected)
    terms.write_bytes(b"wrong license")
    assert issues("agent")
    terms.unlink()
    assert issues("agent")
    terms.write_bytes((root / "ee/LICENSE").read_bytes())
    agent.rename(directory / "unexpected")
    assert issues("agent")
    (directory / "unexpected").unlink()
    assert not issues("agent-terms")
    assert issues("agent")
    (directory / "feature.go").write_bytes(b"// SPDX-License-Identifier: LicenseRef-trstctl-EE\n")
    assert issues("agent-terms")

# A Debian image: the GNU licensed source is taken, a permissive one is not, and
# a copyright file behind a linked folder is read through the link.
status = "".join(f"Package: {n}\nStatus: install ok installed\nVersion: 1-{n}\n{extra}\n\n" for n, extra in (
    ("shell", "Source: bash (5.0)"), ("libfree", ""), ("linked", ""), ("unreadable", "")))
members = {"var/lib/dpkg/status": status.encode(),
           "usr/share/doc/shell/copyright": b"GNU General Public License",
           "usr/share/doc/libfree/copyright": b"Permission is hereby granted",
           "usr/share/doc/other/copyright": b"Expat"}
found = sources.debian_packages(members, {"usr/share/doc/linked": "other"})
assert sorted((s, v) for _, s, v in found) == [("bash", "5.0"), ("unreadable", "1-unreadable")], found

database = "P:busybox\nV:1.0-r0\nL:GPL-2.0-only\no:busybox\nc:abc\n\nP:zlib\nV:2\nL:Zlib\no:zlib\nc:def\n"
assert list(sources.alpine_packages(database, "3.24")) == [("alpine", "busybox", "1.0-r0")]
print("artifact manifest selftest: ok")
