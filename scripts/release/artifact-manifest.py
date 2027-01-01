#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""One table of everything a release publishes, read from the finished files.

For each file of a folder of release files (and each image named) the script
writes: name, version, platform, commit, SHA-256, software bill of materials,
the licenses found inside, whether the license files and notices are there and
complete, the source identity, and the signature and provenance that are beside
it. Archives and packages are opened; the notices are compared again with the
programs that are really inside (tools/notices -check).

It fails when a file is of no known kind, when license files are missing or do
not fit the programs, when paid code is in something that holds none, when two
files name different commits, or when a checksum list does not fit.

Usage: scripts/release/artifact-manifest.py <folder> [--image NAME=REF]...
       [--out manifest.json] [--commit SHA]

Run it in a checkout of the commit that was built.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROGRAM_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe\x00\x00\x00", b"MZ", b"\x00asm")
# A source file's own header. The repository's LICENSE names the identifier too.
EE_HEADER = re.compile(rb"(?m)^[ \t]*(?://|#|/\*|<!--)[ \t]*SPDX-License-Identifier: LicenseRef-trstctl-EE")
EE_PACKAGE = b"trstctl.com/trstctl/ee/"

V = r"(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)"
P = r"(?P<platform>(?:linux|darwin|windows)_(?:amd64|arm64))"
# Pattern, kind. The kind says what the file has to carry:
#   core    license files of the repository and notices of its programs
#   nopaid  the same, and no paid code
#   agent   official relay, with only the BIG-IP device package under ee/
#   agent-terms  the corresponding license archive for the Windows executable
#   client  the terms of clients/ only, and no paid code
#   beside  a plain program whose license files are in another file (named)
#   record  a checksum list, inventory, manifest or evidence: nothing to carry
KINDS = (
    (rf"trstctl_{V}_{P}\.tar\.gz", "core"),
    (rf"trstctl_{P}\.tar\.gz", "core"),
    (rf"trstctl_{V}_{P}\.cdx\.json", "record"),
    (rf"trstctl_{V}_{P}_SHA256SUMS", "record"),
    (rf"trstctl_{V}_source\.tar\.gz", "source"),
    (rf"trstctl_{V}_os-source\.tar\.gz", "os-source"),
    (rf"trstctl_{V}_os-source_SHA256SUMS", "record"),
    (rf"trstctl-cli_{V}_{P}\.(?:tar\.gz|zip)", "nopaid"),
    (rf"trstctl-cli_{V}_(?:manifest\.json|SHA256SUMS)", "record"),
    (rf"trstctl-agent_{V}_{P}\.tar\.gz", "agent"),
    (rf"trstctl-agent_{V}_(?:manifest\.json|SHA256SUMS)", "record"),
    (rf"trstctl-agent_{V}_darwin_(?P<platform>universal)\.pkg", "agent"),
    (rf"trstctl-agent-macos_{V}_(?:manifest\.json|SHA256SUMS)", "record"),
    (rf"trstctl-agent_{V}_(?P<platform>amd64|arm64)\.deb", "agent"),
    (rf"trstctl_{V}_(?P<platform>amd64|arm64)\.deb", "core"),
    (rf"trstctl-agent-{V}-1\.(?P<platform>x86_64|aarch64)\.rpm", "agent"),
    (rf"trstctl-{V}-1\.(?P<platform>x86_64|aarch64)\.rpm", "core"),
    (rf"trstctl-packages_{V}_(?:manifest\.json|SHA256SUMS)", "record"),
    (rf"trstctl-agent-releases_{V}\.tar\.gz", "agent"),
    (rf"trstctl-github-action-v{V}\.tar\.gz", "client"),
    (r"trstctl-github-action-SHA256SUMS", "record"),
    (r"trstctl-compose\.yaml", "record"),
    (r"trstctl-agent\.exe", "beside:trstctl-agent-windows-licenses.zip"),
    (r"trstctl-agent\.msi", "agent"),
    (r"trstctl-agent-windows-licenses\.zip", "agent-terms"),
    (r"SHA256SUMS", "record"),
    (r"trstctl-spire-upstream-authority-(?P<platform>linux-(?:amd64|arm64))",
     "beside:trstctl-spire-upstream-authority-licenses.tar.gz"),
    (r"trstctl-spire-upstream-authority-licenses\.tar\.gz", "nopaid"),
    (r"trstctl-spire-upstream-authority-SHA256SUMS", "record"),
    (rf"terraform-provider-trstctl_{V}_{P}\.zip", "client"),
    (rf"terraform-provider-trstctl_{V}_(?:manifest\.json|SHA256SUMS|SHA256SUMS\.sig)", "record"),
    (rf"trstctl_sdk-{V}-py3-none-any\.whl", "client"),
    (rf"trstctl_sdk-{V}\.tar\.gz", "client"),
    (rf"trstctl-sdk-registry_{V}\.tar\.gz", "client"),
    (rf"trstctl-{V}\.tgz", "nopaid"),
    (rf"trstctl-{V}\.tgz\.sha256", "record"),
    (r"slsa-verifier-v0\.1\.2-(?P<platform>darwin-amd64)", "verifier"),
    (r"slsa-verifier-v0\.1\.2-(?:LICENSE|THIRD_PARTY_NOTICES)\.txt", "record"),
    (r"trstctl-chaos-evidence\.txt|npm-audit-dependency-surfaces\.json", "record"),
    (r"embedded-postgres-security-linux-amd64\.tar\.gz", "record"),
    (r"[A-Za-z0-9._-]+\.intoto\.jsonl", "record"),
)


class Findings(list):
    def add(self, name: str, problem: str) -> None:
        self.append(f"{name}: {problem}")


def classify(name: str) -> tuple[str, str, str] | None:
    for pattern, kind in KINDS:
        found = re.fullmatch(pattern, name)
        if found:
            groups = found.groupdict()
            return kind, groups.get("version") or "", groups.get("platform") or ""
    return None


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- opening archives and packages -----------------------------------------

def put(folder: Path, name: str, body: bytes) -> None:
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    if not parts:
        return
    target = folder.joinpath(*parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)


def untar(data: bytes, folder: Path) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        for entry in tar:
            if entry.isfile():
                put(folder, entry.name, tar.extractfile(entry).read())


def cpio(data: bytes, folder: Path) -> None:
    offset = 0
    while offset + 6 <= len(data):
        magic = data[offset:offset + 6]
        if magic in (b"070701", b"070702"):
            fields = [int(data[offset + 6 + 8 * i:offset + 14 + 8 * i], 16) for i in range(13)]
            mode, size, name_size = fields[1], fields[6], fields[11]
            start = offset + 110
            body = (start + name_size + 3) & ~3
            following = (body + size + 3) & ~3
        elif magic == b"070707":
            mode = int(data[offset + 18:offset + 24], 8)
            name_size = int(data[offset + 59:offset + 65], 8)
            size = int(data[offset + 65:offset + 76], 8)
            start = offset + 76
            body = start + name_size
            following = body + size
        else:
            raise ValueError("not a cpio archive")
        name = data[start:start + name_size - 1].decode("utf-8", "replace")
        if name == "TRAILER!!!":
            return
        if mode & 0o170000 == 0o100000:
            put(folder, name, data[body:body + size])
        offset = following


def decompress(data: bytes) -> bytes:
    if data.startswith(b"\x1f\x8b"):
        return gzip.decompress(data)
    if data.startswith(b"\xfd7zXZ"):
        return lzma.decompress(data)
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return subprocess.run(["zstd", "-dc"], input=data, capture_output=True, check=True).stdout
    return data


def deb(data: bytes, folder: Path) -> None:
    offset = 8
    while offset + 60 <= len(data):
        name = data[offset:offset + 16].decode().strip().rstrip("/")
        size = int(data[offset + 48:offset + 58])
        if name.startswith("data.tar"):
            untar(decompress(data[offset + 60:offset + 60 + size]), folder)
            return
        offset += 60 + size + size % 2
    raise ValueError("no data archive in the deb package")


def rpm(data: bytes, folder: Path) -> None:
    offset = 96
    for header in range(2):
        if data[offset:offset + 3] != b"\x8e\xad\xe8":
            raise ValueError("not an rpm package")
        count, size = struct.unpack(">II", data[offset + 8:offset + 16])
        offset += 16 + 16 * count + size
        if header == 0:
            offset = (offset + 7) & ~7
    cpio(decompress(data[offset:]), folder)


def xar(data: bytes, folder: Path) -> None:
    if data[:4] != b"xar!":
        raise ValueError("not a macOS package")
    header = struct.unpack(">H", data[4:6])[0]
    packed = struct.unpack(">Q", data[8:16])[0]
    toc = ElementTree.fromstring(zlib.decompress(data[header:header + packed]))
    heap = header + packed

    def walk(node, prefix: str) -> None:
        for file in node.findall("file"):
            name = prefix + file.findtext("name", "")
            stored = file.find("data")
            if stored is not None:
                start = heap + int(stored.findtext("offset"))
                body = data[start:start + int(stored.findtext("length"))]
                if "gzip" in stored.find("encoding").get("style", ""):
                    body = zlib.decompress(body)
                if name.rsplit("/", 1)[-1] in ("Payload", "Scripts"):
                    cpio(decompress(body), folder / name)
                else:
                    put(folder, name, body)
            walk(file, name + "/")

    walk(toc.find("toc"), "")


def unpack(path: Path, folder: Path) -> None:
    """Open one archive or package, and the packages inside it."""
    folder.mkdir(parents=True, exist_ok=True)
    name = path.name
    if name.endswith((".tar.gz", ".tgz")):
        untar(path.read_bytes(), folder)
    elif name.endswith((".zip", ".whl", ".jar")):
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if not entry.is_dir():
                    put(folder, entry.filename, archive.read(entry))
    elif name.endswith(".deb"):
        deb(path.read_bytes(), folder)
    elif name.endswith(".rpm"):
        rpm(path.read_bytes(), folder)
    elif name.endswith(".pkg"):
        xar(path.read_bytes(), folder)
    elif name.endswith(".msi"):
        if not shutil.which("msiextract"):
            raise ValueError("msiextract is not installed, so this installer cannot be opened here")
        subprocess.run(["msiextract", "-C", str(folder), str(path)], stdout=subprocess.DEVNULL, check=True)
    else:
        raise ValueError("no way to open this file")


def programs(folder: Path) -> list[Path]:
    found = []
    for path in sorted(folder.rglob("*")):
        if not path.is_file() or path.suffix in (".py", ".txt", ".md", ".class"):
            continue
        with path.open("rb") as stream:
            start = stream.read(8)
        if start.startswith(PROGRAM_MAGIC):
            found.append(path)
    return found


# --- what the opened files have to hold ------------------------------------

class Notices:
    """tools/notices, built once, to compare license files with programs."""

    def __init__(self, work: Path, commit: str) -> None:
        self.binary = work / "notices"
        self.commit = commit
        subprocess.run(["go", "build", "-o", str(self.binary), "./tools/notices"], cwd=ROOT, check=True)

    def check(self, legal: Path, found: list[Path], commit: str, client: bool,
              version: str = "") -> str:
        args = [str(self.binary), "-root", str(ROOT), "-check", str(legal), "-commit", commit]
        if version:
            # The classified artifact filename supplies the expected release.
            # Accept the producer's optional v prefix, then ask the unchanged
            # checker to compare the complete source text using that exact value.
            declared = re.findall(r"(?m)^Version:[ \t]+([^ \t\r\n]+)$",
                                  (legal / "SOURCE.txt").read_text())
            if len(declared) != 1 or declared[0].removeprefix("v") != version:
                return "SOURCE.txt version differs from the artifact filename or is ambiguous"
            args += ["-version", declared[0]]
        if client:
            args.append("-client")
        if not found:
            args.append("-source-only")
        if any(p.name in ("trstctl", "trstctl.exe") for p in found):
            args.append("-console")
        for path in found:
            args += ["-binary", str(path)]
        done = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        return "" if done.returncode == 0 else done.stderr.strip().removeprefix("notices: ")


def license_names(folder: Path) -> list[str]:
    names = set()
    for path in folder.rglob("*"):
        if not path.is_file() or not path.name.startswith("LICENSE") or path.stat().st_size > 200_000:
            continue
        text = path.read_text(errors="replace")
        if path.name == "LICENSE.ee":
            names.add("LicenseRef-trstctl-EE")
        elif "Business Source License 1.1" in text:
            names.add("BUSL-1.1")
        elif text.startswith("Mozilla Public License Version 2.0"):
            names.add("MPL-2.0")
        elif path.name == "LICENSE.PostgreSQL":
            names.add("PostgreSQL")
        elif path.name == "LICENSE.Node.js":
            names.add("Node.js (MIT)")
    return sorted(names)


# The file that names the source. A Python source archive and its wheel carry it
# under a name that setuptools takes up by itself.
SOURCE_NAMES = ("SOURCE.txt", "NOTICE.source.txt")


def legal_folders(folder: Path) -> list[Path]:
    return sorted({p.parent for name in SOURCE_NAMES for p in folder.rglob(name)})


def source_commits(legal: Path) -> set[str]:
    commits = set()
    for path in (legal / name for name in SOURCE_NAMES if (legal / name).is_file()):
        commits |= set(re.findall(r"(?m)^Commit:\s+(\S+)$", path.read_text(errors="replace")))
    return commits


# The official agent links exactly ee/appliancehsm/device. Go programs
# contain the package name, symbols and the source paths of their methods.
# A subpackage or another package with a common prefix is not this one.
AGENT_PACKAGE = re.compile(re.escape(EE_PACKAGE) + rb"appliancehsm/device(?=\x00|\.|/[a-zA-Z0-9_]+\.go\x00)")
AGENT_NAME = re.compile(r"trstctl-agent(?:_(?:darwin|linux|windows)_(?:amd64|arm64))?(?:\.exe)?")


def agent_findings(name: str, kind: str, folder: Path, findings: Findings) -> None:
    """Check the actual release binaries in addition to the build's go list gate."""
    terms, agents = 0, 0
    for path in folder.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(folder).as_posix()
        body = path.read_bytes()
        if re.search(r"(^|/)ee/", relative) or EE_HEADER.search(body[:2000]):
            findings.add(name, f"unexpected paid source in {relative}")
        if path.name == "LICENSE.ee":
            terms += 1
            if body != (ROOT / "ee/LICENSE").read_bytes():
                findings.add(name, f"wrong Enterprise license in {relative}")
        if not body.startswith(PROGRAM_MAGIC):
            continue
        if kind != "agent" or not AGENT_NAME.fullmatch(path.name):
            findings.add(name, f"unexpected program {relative}")
            continue
        agents += 1
        matches = list(AGENT_PACKAGE.finditer(body))
        if not matches or len(matches) != body.count(EE_PACKAGE):
            findings.add(name, f"{relative} must link exactly ee/appliancehsm/device under ee/")
    if not terms:
        findings.add(name, "missing Enterprise license for the agent")
    if kind == "agent" and not agents:
        findings.add(name, "no agent program")


def paid_findings(name: str, kind: str, folder: Path, findings: Findings) -> None:
    if kind in ("agent", "agent-terms"):
        agent_findings(name, kind, folder, findings)
        return
    for path in folder.rglob("*"):
        if not path.is_file():
            continue
        body = path.read_bytes()
        relative = path.relative_to(folder).as_posix()
        if path.name == "LICENSE.ee" or re.search(r"(^|/)ee/", relative) \
                or (body.startswith(PROGRAM_MAGIC) and EE_PACKAGE in body) \
                or (not body.startswith(PROGRAM_MAGIC) and EE_HEADER.search(body[:2000])):
            findings.add(name, f"holds paid code or its terms ({relative}), which this kind of file holds none of")
            return


def check_tree(name: str, kind: str, folder: Path, notices: Notices, findings: Findings,
               version: str = "") -> dict:
    """Compare the license files of one opened artifact with its programs."""
    found = programs(folder)
    folders = legal_folders(folder)
    row = {"licenses": license_names(folder), "notices": "missing", "commits": set(), "components": 0}
    if not folders:
        findings.add(name, "holds no license files and no source address")
        return row
    problems = []
    for legal in folders:
        commits = source_commits(legal)
        row["commits"] |= commits
        notice = legal / "THIRD_PARTY_NOTICES.txt"
        if notice.is_file():
            row["components"] = len(re.findall(r"(?m)^  \S", notice.read_text(errors="replace").split("\n=====")[0]))
        if not (legal / "LICENSE").is_file():
            problems.append(f"no LICENSE beside the source address in {legal.relative_to(folder)}")
            continue
        if not (legal / "SOURCE.txt").is_file():
            # Built by setuptools, from the files that the release wrote.
            if not (legal / "LICENSE").read_text().startswith("Mozilla Public License Version 2.0"):
                problems.append("its LICENSE is not the text of clients/")
            continue
        problem = notices.check(legal, found, next(iter(commits), ""), kind == "client", version)
        if problem:
            problems.append(problem)
    for problem in problems:
        findings.add(name, problem)
    row["notices"] = "incomplete" if problems else "complete"
    return row


def check_artifact(path: Path, kind: str, work: Path, notices: Notices, findings: Findings,
                   version: str = "") -> dict:
    folder = work / "opened" / path.name
    row = {"licenses": [], "notices": "not needed", "commits": set(), "components": 0}
    try:
        if kind in ("core", "nopaid", "client", "agent", "agent-terms"):
            unpack(path, folder)
            if path.name.startswith("trstctl-sdk-registry_"):
                return check_registry(path.name, folder, work, notices, findings, version)
            row = check_tree(path.name, kind, folder, notices, findings, version)
            if kind != "core":
                paid_findings(path.name, kind, folder, findings)
        elif kind == "source":
            with tarfile.open(path) as tar:
                top = {n.split("/", 2)[1] for n in tar.getnames() if n.count("/") >= 1}
            if not {"LICENSE", "NOTICE", "mpl-modules"} <= top:
                findings.add(path.name, "the source archive lacks LICENSE, NOTICE or the MPL modules")
            row.update(licenses=["BUSL-1.1", "LicenseRef-trstctl-EE", "MPL-2.0"], notices="own license files")
        elif kind == "os-source":
            with tarfile.open(path) as tar:
                if not any(n.endswith("/MANIFEST.txt") for n in tar.getnames()):
                    findings.add(path.name, "the image source archive has no MANIFEST.txt")
            row.update(licenses=["GPL and LGPL sources"], notices="own license files")
        elif kind == "verifier":
            for suffix in ("LICENSE.txt", "THIRD_PARTY_NOTICES.txt"):
                if not (path.parent / f"slsa-verifier-v0.1.2-{suffix}").is_file():
                    findings.add(path.name, f"its {suffix} is not in the release")
            row.update(licenses=["Apache-2.0"], notices="beside")
    except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile, subprocess.CalledProcessError) as err:
        findings.add(path.name, f"cannot be checked: {err}")
        row["notices"] = "not checked"
    return row


def check_registry(name: str, folder: Path, work: Path, notices: Notices, findings: Findings,
                   version: str = "") -> dict:
    """The SDK registry holds one package per language, each with its own files."""
    total = {"licenses": license_names(folder), "notices": "complete", "commits": set(), "components": 0}
    packages = [p for p in folder.rglob("*") if p.name.endswith((".zip", ".whl", ".tgz", ".jar"))]
    if len(packages) < 3:
        findings.add(name, f"holds only {len(packages)} SDK packages")
    for package in packages:
        inside = work / "opened" / f"{name}.{package.name}"
        unpack(package, inside)
        row = check_tree(f"{name}/{package.name}", "client", inside, notices, findings, version)
        paid_findings(f"{name}/{package.name}", "client", inside, findings)
        total["licenses"] = sorted(set(total["licenses"]) | set(row["licenses"]))
        total["commits"] |= row["commits"]
        if row["notices"] != "complete":
            total["notices"] = row["notices"]
    return total


def check_image(label: str, reference: str, work: Path, notices: Notices, findings: Findings) -> dict:
    """Read the license files and the programs of an image from an unstarted container."""
    folder = work / "images" / label
    container = subprocess.check_output(["docker", "create", reference, "/unused"], text=True).strip()
    try:
        for source, target in (("/usr/share/licenses/trstctl", "licenses"), ("/usr/local/bin", "bin")):
            (folder / target).parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["docker", "cp", f"{container}:{source}", str(folder / target)],
                           capture_output=True, check=False)
    finally:
        subprocess.run(["docker", "rm", container], stdout=subprocess.DEVNULL, check=True)
    inspect = json.loads(subprocess.check_output(["docker", "image", "inspect", reference]))[0]
    legal = folder / "licenses"
    row = {"name": label, "file": reference, "kind": "image", "version": "",
           "platform": f"{inspect['Os']}_{inspect['Architecture']}", "sha256": inspect["Id"].removeprefix("sha256:"),
           "licenses": [], "notices": "missing", "commits": set(), "components": 0}
    if not (legal / "SOURCE.txt").is_file() or not (legal / "LICENSE").is_file():
        findings.add(label, "the image holds no license files in /usr/share/licenses/trstctl")
        return row
    if not (legal / "OS_PACKAGES.txt").is_file():
        findings.add(label, "the image does not list the packages of its base system")
    own = [p for p in programs(folder / "bin") if p.name.startswith(("trstctl", "nats-server"))] \
        if (folder / "bin").is_dir() else []
    commits = source_commits(legal)
    version = re.search(r"(?m)^Version:\s+(\S+)$", (legal / "SOURCE.txt").read_text())
    row.update(licenses=license_names(legal), commits=commits, version=version.group(1) if version else "")
    problem = notices.check(legal, own, next(iter(commits), ""), False)
    if problem:
        findings.add(label, problem)
    row["notices"] = "incomplete" if problem else "complete"
    return row


# --- what is said about the files from outside -----------------------------

def provenance(folder: Path, findings: Findings) -> dict[str, str]:
    """digest -> the provenance file that names it."""
    named = {}
    for path in sorted(folder.glob("*.intoto.jsonl")):
        try:
            for line in path.read_text().splitlines():
                envelope = json.loads(line)
                envelope = envelope.get("dsseEnvelope", envelope)
                statement = json.loads(base64.b64decode(envelope["payload"]))
                for subject in statement["subject"]:
                    named[subject["digest"]["sha256"]] = path.name
        except (ValueError, KeyError, TypeError) as err:
            findings.add(path.name, f"is not a provenance record: {err}")
    return named


def check_sums(folder: Path, findings: Findings) -> None:
    for path in sorted(folder.iterdir()):
        if not path.name.endswith(("SHA256SUMS", ".tgz.sha256")):
            continue
        for line in path.read_text().splitlines():
            digest, _, name = line.partition("  ")
            target = folder / name.strip()
            if not target.is_file():
                findings.add(path.name, f"names {name}, which is not in the release")
            elif sha256(target) != digest:
                findings.add(path.name, f"the checksum of {name} does not fit")


def manifest(folder: Path, images: list[str], commit: str) -> tuple[list[dict], Findings]:
    findings = Findings()
    rows = []
    files = sorted(p for p in folder.iterdir() if p.is_file())
    if not files:
        raise SystemExit(f"no release files in {folder}")
    records = provenance(folder, findings)
    check_sums(folder, findings)
    with tempfile.TemporaryDirectory(prefix="trstctl-manifest-") as temporary:
        work = Path(temporary)
        notices = Notices(work, commit)
        for path in files:
            known = classify(path.name)
            if known is None:
                findings.add(path.name, "is a file of no known kind")
                continue
            kind, version, platform = known
            digest = sha256(path)
            row = {"name": path.name, "kind": kind.split(":")[0], "version": version, "platform": platform,
                   "sha256": digest}
            if kind.startswith("beside:"):
                beside = folder / kind.split(":", 1)[1]
                if beside.is_file():
                    opened = work / "beside" / path.name
                    unpack(beside, opened)
                    shutil.copyfile(path, opened / path.name)
                    program_kind = "agent" if path.name == "trstctl-agent.exe" else "nopaid"
                    row.update(check_tree(path.name, program_kind, opened, notices, findings, version))
                    paid_findings(path.name, program_kind, opened, findings)
                    row["notices"] += f" in {beside.name}"
                else:
                    findings.add(path.name, f"its license files ({beside.name}) are not in the release")
                    row.update(licenses=[], notices="missing", commits=set(), components=0)
            else:
                row.update(check_artifact(path, kind, work, notices, findings, version))
            if path.name.endswith("_manifest.json"):
                recorded = json.loads(path.read_text()).get("source_commit")
                row["commits"] = {recorded} if recorded else set()
            inventory = folder / re.sub(r"\.tar\.gz$", ".cdx.json", path.name)
            row["sbom"] = inventory.name if inventory != path and inventory.is_file() else ""
            signature = folder / f"{path.name}.sig"
            row["signature"] = signature.name if signature.is_file() else ""
            row["provenance"] = records.get(digest, "")
            rows.append(row)
        for image in images:
            label, _, reference = image.partition("=")
            row = check_image(label, reference, work, notices, findings)
            row.update(sbom="", signature="", provenance=records.get(row["sha256"], ""))
            rows.append(row)
    seen = {c for row in rows for c in row.get("commits", set())}
    expected = commit or (sorted(seen)[0] if seen else "")
    for row in rows:
        other = {c for c in row.get("commits", set()) if not expected.startswith(c[:12])}
        if other:
            findings.add(row["name"], f"was built from {', '.join(sorted(other))}, not {expected}")
        row["commit"] = ",".join(sorted(row.pop("commits", set())))
    return rows, findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--image", action="append", default=[], help="NAME=REFERENCE of a local image")
    parser.add_argument("--out", type=Path, help="write the table as JSON")
    parser.add_argument("--commit", default="", help="the commit every file must name")
    args = parser.parse_args()
    rows, findings = manifest(args.folder.resolve(), args.image, args.commit)
    if args.out:
        args.out.write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    print(f"{'file':62} {'platform':16} {'licenses':34} {'notices':12} sbom/sig/provenance")
    for row in rows:
        if row["kind"] == "record":
            continue
        marks = "/".join("y" if row[k] else "-" for k in ("sbom", "signature", "provenance"))
        print(f"{row['name'][:62]:62} {row['platform']:16} {','.join(row['licenses'])[:34]:34} "
              f"{row['notices'].split(' in ')[0]:12} {marks}")
    print(f"{len(rows)} files and images, {sum(r['kind'] == 'record' for r in rows)} of them records")
    for finding in findings:
        print(f"FAIL {finding}")
    print("artifact-manifest:", "FAIL" if findings else "OK")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
