#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Collect the source of the GPL and LGPL packages that the release's images hold.

A web address is not enough for them: somebody who has an image without internet
access gets the source from the same release, as one archive. The script reads
the package database of each image, takes every package under a GNU license, and
fetches the exact source of that version:

  * Debian: the files of the source package from the dated Debian snapshot that
    the images are built from, checked against the SHA-256 of its index. The
    index is taken only when the Release file that names it carries a signature
    of Debian's archive keys. For OpenSC, also include the local build and
    installation scripts that produce the agent's libraries;
  * Alpine: the build folder of the package at the commit that the package
    records, taken with git, which checks every file against that commit's
    identifier, and the upstream files it names, checked against the SHA-512 in
    that folder.

External files are read over https. Debian's archive keys come from the Debian image
that .github/base-image-digests.env pins, or from --debian-keyring. The script
needs docker, git and gpgv.

Usage: os-sources.py [--platform P]... <version> <outdir> <image>...   (collect and fetch)
       os-sources.py --list <image>...                                (show what it would fetch)

With --platform (such as linux/amd64) each image is read for every platform
named, pulled from its registry. Without it the local Docker engine holds them.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import io
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SNAPSHOT = "20261201T000000Z"
DEBIAN_ARCHIVES = (
    ("debian", "bookworm"), ("debian", "bookworm-updates"), ("debian-security", "bookworm-security"),
)
SNAPSHOT_URL = "https://snapshot.debian.org"
# Where a version that the dated suites no longer list may have been published.
EARLIER_SUITES = {
    "debian": ("bookworm-proposed-updates", "bookworm", "bookworm-updates", "unstable"),
    "debian-security": ("bookworm-security",),
}
APORTS = "https://gitlab.alpinelinux.org/alpine/aports.git"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles"
AGENT = {"User-Agent": "release-source-collector"}


def copyleft(expression: str) -> bool:
    """Whether a license expression or a copyright file names a GNU license."""
    return "GPL" in expression or "GNU General Public" in expression or "GNU Lesser" in expression \
        or "GNU Library" in expression


def records(text: str) -> list[str]:
    return [block for block in text.split("\n\n") if block.strip()]


def field(block: str, name: str) -> str:
    found = re.search(rf"(?m)^{name}:[ \t]*(.*)$", block)
    return found.group(1).strip() if found else ""


def alpine_packages(database: str, release: str) -> dict:
    """Copyleft source packages of an apk database, keyed by what identifies their source."""
    found = {}
    for block in records(database):
        values = dict(line.split(":", 1) for line in block.splitlines() if re.match(r"^[PVLoc]:", line))
        if values.get("P", ".").startswith(".") or not copyleft(values.get("L", "")):
            continue
        key = ("alpine", values["o"], values["V"])
        found[key] = {"system": "alpine", "source": values["o"], "version": values["V"],
                      "license": values["L"], "commit": values["c"], "release": release}
    return found


def debian_packages(members: dict[str, bytes], links: dict[str, str]) -> dict:
    """Copyleft source packages of a Debian image: by their copyright files."""
    blocks = []
    for name, body in members.items():
        if name == "var/lib/dpkg/status" or (name.startswith("var/lib/dpkg/status.d/")
                                             and not name.endswith(".md5sums")):
            blocks += records(body.decode("utf-8", "replace"))
    found = {}
    for block in blocks:
        package = field(block, "Package")
        if not package or (field(block, "Status") and not field(block, "Status").endswith(" installed")):
            continue
        source, _, built = field(block, "Source").partition(" ")
        source = source or package
        version = built.strip("()") or field(block, "Version")
        text = members.get(resolve(f"usr/share/doc/{package}/copyright", links))
        # A package without a readable copyright file is taken: its source costs
        # less than a wrong guess.
        if source == "opensc" or text is None or copyleft(text.decode("utf-8", "replace")):
            found[("debian", source, version)] = {"system": "debian", "source": source, "version": version}
    return found


def resolve(path: str, links: dict[str, str]) -> str:
    """Follow the symlinks of an image's file system, folder by folder."""
    for _ in range(16):
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            head = "/".join(parts[:i])
            if head not in links:
                continue
            target = links[head]
            base = [] if target.startswith("/") else parts[:i - 1]
            for part in target.strip("/").split("/"):
                if part == "..":
                    base = base[:-1]
                elif part not in (".", ""):
                    base.append(part)
            path = "/".join(base + parts[i:])
            break
        else:
            return path
    return path


def image_packages(image: str, platform: str = "") -> dict:
    """Read the package database of an image through an unstarted container."""
    options = []
    if platform:
        options = ["--platform", platform]
        subprocess.run(["docker", "pull", "--quiet", *options, image], check=True)
    container = subprocess.check_output(["docker", "create", *options, image, "/unused"], text=True).strip()
    members: dict[str, bytes] = {}
    links: dict[str, str] = {}
    try:
        with subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE) as export:
            with tarfile.open(fileobj=export.stdout, mode="r|") as tar:
                for entry in tar:
                    name = entry.name.removeprefix("./")
                    if entry.issym():
                        links[name] = entry.linkname
                    elif entry.isfile() and (name in ("lib/apk/db/installed", "etc/alpine-release")
                                             or name.startswith(("var/lib/dpkg/", "usr/share/doc/",
                                                                 "usr/lib/apk/db/installed"))):
                        members[name] = tar.extractfile(entry).read()
            if export.wait() != 0:
                raise SystemExit(f"docker export failed for {image}")
    finally:
        subprocess.run(["docker", "rm", container], stdout=subprocess.DEVNULL, check=True)
    database = members.get("lib/apk/db/installed") or members.get("usr/lib/apk/db/installed")
    if database is not None:
        release = ".".join(members["etc/alpine-release"].decode().strip().split(".")[:2])
        return alpine_packages(database.decode(), release)
    found = debian_packages(members, links)
    if not any(name.startswith("var/lib/dpkg/status") for name in members):
        raise SystemExit(f"{image} holds neither an apk nor a dpkg database")
    return found


def fetch(url: str) -> bytes:
    for delay in (0, 5, 15, 45, 90):
        time.sleep(delay)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=300) as response:
                return response.read()
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise FileNotFoundError(url) from err
            problem = err
        except (OSError, http.client.HTTPException) as err:
            problem = err
    raise SystemExit(f"could not fetch {url}: {problem}")


def checked(url: str, algorithm: str, digest: str) -> bytes:
    body = fetch(url)
    if hashlib.new(algorithm, body).hexdigest() != digest:
        raise SystemExit(f"{url} does not have the {algorithm} that was recorded for it")
    return body


def debian_keyring(folder: Path) -> Path:
    """Debian's archive keys, out of the Debian image that this repository pins."""
    pins = (Path(__file__).resolve().parents[2] / ".github/base-image-digests.env").read_text()
    pin = re.search(r"(?m)^DEBIAN_BOOKWORM_SLIM=(sha256:[0-9a-f]{64})$", pins)
    if not pin:
        raise SystemExit("base-image-digests.env pins no DEBIAN_BOOKWORM_SLIM image")
    container = subprocess.check_output(["docker", "create", f"debian@{pin.group(1)}", "/unused"], text=True).strip()
    keyring = folder / "debian-archive-keyring.gpg"
    try:
        subprocess.run(["docker", "cp", "-L", f"{container}:/usr/share/keyrings/{keyring.name}", str(keyring)],
                       check=True, stdout=subprocess.DEVNULL)
    finally:
        subprocess.run(["docker", "rm", container], stdout=subprocess.DEVNULL, check=True)
    return keyring


def signed_text(document: bytes, keyring: Path) -> str:
    """The text of a clear-signed file, once one of the keys signed it."""
    with tempfile.TemporaryDirectory() as folder:
        signed = Path(folder) / "InRelease"
        signed.write_bytes(document)
        done = subprocess.run(
            ["gpgv", "--homedir", folder, "--status-fd", "2", "--keyring", str(keyring.resolve()),
             "--output", "-", str(signed)], capture_output=True, check=False)
    # A Release file is signed by several keys, and the keyring need not hold
    # each of them: one good signature counts, a bad or revoked one never.
    status = [line.split()[1] for line in done.stderr.decode(errors="replace").splitlines() if line.startswith("[GNUPG:] ")]
    if "VALIDSIG" not in status or "BADSIG" in status or "REVKEYSIG" in status or not done.stdout:
        raise SystemExit("the Release file carries no good signature of Debian's archive keys")
    return done.stdout.decode("utf-8", "replace")


def suite_index(archive: str, suite: str, stamp: str, keyring: Path) -> dict:
    """(source, version) -> (folder URL, {file: sha256}) of one signed suite."""
    base = f"{SNAPSHOT_URL}/archive/{archive}/{stamp}"
    release = signed_text(fetch(f"{base}/dists/{suite}/InRelease"), keyring)
    listed = re.search(r"(?m)^SHA256:\n((?:[ \t].*\n?)+)", release)
    digests = {line.split()[2]: line.split()[0] for line in (listed.group(1).splitlines() if listed else []) if line.strip()}
    name = "main/source/Sources.xz"
    if name not in digests:
        raise SystemExit(f"the signed Release file of {archive} {suite} names no {name}")
    text = lzma.decompress(checked(f"{base}/dists/{suite}/{name}", "sha256", digests[name])).decode("utf-8", "replace")
    index = {}
    for block in records(text):
        section = re.search(r"(?m)^Checksums-Sha256:\n((?:[ \t].*\n?)+)", block)
        if not section:
            continue
        files = {line.split()[2]: line.split()[0] for line in section.group(1).splitlines() if line.strip()}
        index[(field(block, "Package"), field(block, "Version"))] = (f"{base}/{field(block, 'Directory')}", files)
    return index


def debian_index(keyring: Path) -> dict:
    """The signed source indexes of the dated snapshot."""
    index = {}
    for archive, suite in DEBIAN_ARCHIVES:
        index.update(suite_index(archive, suite, SNAPSHOT, keyring))
    return index


def earlier_entry(key: tuple[str, str], keyring: Path, seen: dict) -> tuple | None:
    """The signed entry of a version that the dated suites no longer list: in a
    suite of the day on which the snapshot service first saw its files. The
    service only says where to look; the signature decides."""
    listing = json.loads(fetch(f"{SNAPSHOT_URL}/mr/package/{urllib.parse.quote(key[0])}/"
                               f"{urllib.parse.quote(key[1])}/srcfiles?fileinfo=1"))
    places = {(info["archive_name"], info["first_seen"])
              for infos in listing["fileinfo"].values() for info in infos if info["name"].endswith(".dsc")}
    for archive, stamp in sorted(places):
        for suite in EARLIER_SUITES.get(archive, ()):
            if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", stamp):
                continue
            if (archive, suite, stamp) not in seen:
                try:
                    seen[(archive, suite, stamp)] = suite_index(archive, suite, stamp, keyring)
                except FileNotFoundError:
                    seen[(archive, suite, stamp)] = {}
            if key in seen[(archive, suite, stamp)]:
                return seen[(archive, suite, stamp)][key]
    return None


def opensc_recipe(version: str, files: dict[str, str]) -> list[tuple[str, bytes]]:
    """Bind the image's source version and signed Debian index to the offline rebuild."""
    folder = Path(__file__).resolve().parents[2] / "deploy/docker"
    recipe = {name: (folder / name).read_bytes()
              for name in ("build-opensc.sh", "Dockerfile.agent-pkcs11", "hsm-runtime.sh")}
    pins = {name: digest for digest, name in re.findall(
        r"(?m)^([0-9a-f]{64})  (opensc_\S+)$", recipe["build-opensc.sh"].decode())}
    if f"opensc_{version}.dsc" not in pins or pins != files:
        raise SystemExit(f"the signed OpenSC {version} source files differ from the agent build inputs")
    return [(f"deploy/docker/{name}", body) for name, body in recipe.items()]


def debian_files(package: dict, index: dict, keyring: Path, seen: dict) -> list[tuple[str, bytes]]:
    key = (package["source"], package["version"])
    entry = index.get(key) or earlier_entry(key, keyring, seen)
    if not entry:
        raise SystemExit(f"no signed Debian index names {key[0]} {key[1]}: its source cannot be checked")
    folder, files = entry
    recipe = opensc_recipe(key[1], files) if key[0] == "opensc" else []
    return [(name, checked(f"{folder}/{name}", "sha256", digest))
            for name, digest in sorted(files.items())] + recipe


def git(repository: Path, *arguments: str) -> bytes:
    """Run git on the collector's own repository, with nobody's settings."""
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    for delay in (0, 5, 15, 45):
        time.sleep(delay)
        done = subprocess.run(["git", "-c", "transfer.fsckObjects=true", "--git-dir", str(repository), *arguments],
                              capture_output=True, env=environment, check=False)
        if done.returncode == 0:
            return done.stdout
    raise SystemExit(f"git {arguments[0]} failed: {done.stderr.decode(errors='replace')[-500:]}")


def aports_repository(folder: Path) -> Path:
    """An empty repository that fetches from Alpine's build files what is asked."""
    repository = folder / "aports.git"
    subprocess.run(["git", "init", "--quiet", "--bare", str(repository)], check=True)
    git(repository, "remote", "add", "origin", APORTS)
    return repository


def alpine_files(package: dict, repository: Path) -> list[tuple[str, bytes]]:
    name, commit = package["source"], package["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name):
        raise SystemExit(f"the image records no usable build commit for {name}")
    # git names each object by its content, so a server cannot answer for this
    # commit with another folder.
    git(repository, "fetch", "--quiet", "--depth=1", "--filter=blob:none", "origin", commit)
    folder: dict[str, bytes] = {}
    for place in (f"main/{name}", f"community/{name}"):
        wanted = {}
        for line in git(repository, "ls-tree", "-r", "-z", commit, "--", place).split(b"\0"):
            if not line:
                continue
            meta, path = line.decode().split("\t", 1)
            mode, kind, identifier = meta.split()
            if kind == "blob" and mode != "120000":
                wanted[path.removeprefix(place + "/")] = identifier
        if wanted:
            # One request for the folder's files, not one for each.
            git(repository, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--filter=blob:none",
                "origin", *sorted(set(wanted.values())))
        folder = {path: git(repository, "cat-file", "blob", identifier) for path, identifier in wanted.items()}
        if "APKBUILD" in folder:
            break
    if "APKBUILD" not in folder:
        raise SystemExit(f"no build file for {name} at Alpine commit {commit}")
    sums = re.search(r'(?m)^sha512sums="\n(.*?)"', folder["APKBUILD"].decode(), re.S)
    out = [(f"aports/{path}", body) for path, body in sorted(folder.items())]
    for line in (sums.group(1).splitlines() if sums else []):
        if not line.strip():
            continue
        digest, file = line.split()
        if file in folder:
            if hashlib.sha512(folder[file]).hexdigest() != digest:
                raise SystemExit(f"{name}: {file} differs from the SHA-512 in its build file")
            continue
        out.append((f"distfiles/{file}", checked(f"{DISTFILES}/v{package['release']}/{file}", "sha512", digest)))
    return out


def archive(version: str, packages: list[dict], destination: Path, keyring: Path | None = None) -> None:
    work, seen, index, repository = destination.parent, {}, {}, None
    if any(p["system"] == "debian" for p in packages):
        keyring = keyring or debian_keyring(work)
        index = debian_index(keyring)
    if any(p["system"] == "alpine" for p in packages):
        repository = aports_repository(work)
    lines = []
    with destination.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0,
                                                      compresslevel=1) as packed:
        with tarfile.open(fileobj=packed, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            prefix = f"trstctl_{version}_os-source"

            def add(name: str, body: bytes) -> None:
                entry = tarfile.TarInfo(f"{prefix}/{name}")
                entry.size, entry.mode = len(body), 0o644
                tar.addfile(entry, io.BytesIO(body))

            for package in packages:
                folder = f"{package['system']}/{package['source']}_{package['version'].replace(':', '_')}"
                files = debian_files(package, index, keyring, seen) if package["system"] == "debian" \
                    else alpine_files(package, repository)
                if not files:
                    raise SystemExit(f"no source file for {package['source']} {package['version']}")
                lines.append(f"{package['system']} {package['source']} {package['version']} "
                             f"{package.get('license', '')}".rstrip())
                for name, body in files:
                    add(f"{folder}/{name}", body)
                    lines.append(f"  {hashlib.sha256(body).hexdigest()}  {folder}/{name}")
                print(f"source of {lines[-len(files) - 1]}", flush=True)
            add("MANIFEST.txt", ("\n".join(lines) + "\n").encode())
            add("README.txt", (
                f"Source of the GPL and LGPL packages in the images of trstctl v{version}.\n\n"
                "MANIFEST.txt names each package, its version and the SHA-256 of each file.\n"
                "A Debian folder holds the source package (.dsc, original archive, Debian changes).\n"
                "For OpenSC, deploy/docker/ in that folder also holds the agent's build recipe.\n"
                "An Alpine folder holds the build folder (aports) and the upstream files it builds from.\n"
            ).encode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="print the packages and fetch nothing")
    parser.add_argument("--platform", action="append", help="read each image for this platform (repeat)")
    parser.add_argument("--debian-keyring", type=Path, help="Debian's archive keys, instead of the pinned image's")
    parser.add_argument("arguments", nargs="+")
    args = parser.parse_args()
    version, out, images = "", None, args.arguments
    if not args.list:
        if len(args.arguments) < 3:
            parser.error("give the version, the output folder and at least one image")
        version, out, images = args.arguments[0].removeprefix("v"), Path(args.arguments[1]), args.arguments[2:]
        if not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", version):
            parser.error("use a version tag such as v1.2.3")
    packages: dict = {}
    for image in images:
        for platform in args.platform or [""]:
            found = image_packages(image, platform)
            print(f"{image} {platform}: {len(found)} source packages under a GNU license", flush=True)
            packages.update(found)
    ordered = [packages[key] for key in sorted(packages)]
    if args.list:
        for package in ordered:
            print(package["system"], package["source"], package["version"], package.get("license", ""))
        return 0
    out.mkdir(parents=True, exist_ok=True)
    name = f"trstctl_{version}_os-source.tar.gz"
    with tempfile.TemporaryDirectory(dir=out) as work:
        archive(version, ordered, Path(work) / name, args.debian_keyring)
        (Path(work) / name).replace(out / name)
    digest = hashlib.sha256()
    with (out / name).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    (out / f"trstctl_{version}_os-source_SHA256SUMS").write_text(f"{digest.hexdigest()}  {name}\n")
    print(f"{name}: {len(ordered)} source packages, {(out / name).stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
