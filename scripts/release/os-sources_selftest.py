#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The source collector against a server that lies: a Debian index that Debian's
key did not sign, or that its signed Release file does not name, and a git server
that hands out other content for an Alpine commit. Needs git, gpg and gpgv; the
keys are made for this run."""

import hashlib
import http.server
import importlib.util
import lzma
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import zlib
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("os_sources", Path(__file__).parent / "os-sources.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

PACKAGE = {"source": "glibc", "version": "2.36-9"}
GOOD, EVIL = b"the source that Debian published", b"not the source that Debian published"


def index_of(body: bytes) -> bytes:
    return lzma.compress((f"Package: glibc\nVersion: 2.36-9\nDirectory: pool/main/g/glibc\nChecksums-Sha256:\n"
                          f" {hashlib.sha256(body).hexdigest()} {len(body)} glibc_2.36.orig.tar.xz\n\n").encode())


def release_of(index: bytes) -> str:
    return f"Suite: test\nSHA256:\n {hashlib.sha256(index).hexdigest()} {len(index)} main/source/Sources.xz\n"


class Signer:
    def __init__(self, home: Path):
        home.mkdir(mode=0o700)
        self.gpg = ["gpg", "--homedir", str(home), "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run([*self.gpg, "--quick-generate-key", "archive@example.test", "ed25519", "sign", "never"],
                       check=True, capture_output=True)
        self.keyring = home / "keyring.gpg"
        self.keyring.write_bytes(subprocess.check_output([*self.gpg, "--export"]))

    def sign(self, text: str) -> bytes:
        return subprocess.check_output([*self.gpg, "--clearsign"], input=text.encode())


served: dict = {}


class Server(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.rsplit("/", 1)[1]
        body = served.get(name)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *args):
        pass


def refused(what, call) -> None:
    try:
        call()
    except SystemExit as err:
        print(f"refused: {what}: {err}")
        return
    raise AssertionError(f"accepted: {what}")


def opensc(work: Path) -> None:
    # The reduced agent has two locally rebuilt binaries from one Debian source.
    version = "0.23.0-0.3+deb12u2"
    status = "".join(f"Package: {name}\nStatus: install ok installed\nArchitecture: arm64\n"
                     f"Source: opensc ({version})\nVersion: {version}+trstctl1\n\n"
                     for name in ("opensc", "opensc-pkcs11"))
    status += ("Package: libc6\nStatus: install ok installed\nArchitecture: arm64\n"
               "Source: glibc (2.36-9)\nVersion: 2.36-9\n\n")
    members = {"var/lib/dpkg/status": status.encode()}
    for name in ("opensc", "opensc-pkcs11", "libc6"):
        members[f"usr/share/doc/{name}/copyright"] = b"LGPL-2.1"
    packages = tool.debian_packages(members, {})
    assert set(packages) == {("debian", "opensc", version), ("debian", "glibc", "2.36-9")}
    pins = {
        f"opensc_{version}.dsc": "76f2ac02b702ef0ab7b520ff199e4cc3709d56022e6d436bc1c55f3d1e36102a",
        "opensc_0.23.0.orig.tar.gz": "a08b475834e3c3b0efd9bfc46adfcc3440d3975c2fb3ab2ef29342b879d41370",
        f"opensc_{version}.debian.tar.xz": "ac259b36979e9d8cb5677c79865116a759f473fd7cbd97548d7828b358a95a5a",
    }
    index = {("opensc", version): ("fixture", pins), ("glibc", "2.36-9"): ("fixture", {"glibc.tar": "0" * 64})}
    destination = work / "image-source.tar.gz"
    # Only stand in for the signed download path exercised below by debian().
    with patch.object(tool, "debian_index", return_value=index), patch.object(tool, "checked", return_value=GOOD):
        tool.archive("0.7.6", list(packages.values()), destination, work / "unused")
        with tarfile.open(destination) as archive:
            prefix = "trstctl_0.7.6_os-source/"
            manifest = archive.extractfile(prefix + "MANIFEST.txt").read().decode()
            assert manifest.count(f"debian opensc {version}\n") == 1 and "+trstctl1" not in manifest
            assert "debian glibc 2.36-9\n" in manifest
            for recipe in ("build-opensc.sh", "Dockerfile.agent-pkcs11", "hsm-runtime.sh"):
                name = f"deploy/docker/{recipe}"
                path = f"debian/opensc_{version}/{name}"
                body = (Path(__file__).resolve().parents[2] / name).read_bytes()
                assert archive.extractfile(prefix + path).read() == body
                assert f"  {hashlib.sha256(body).hexdigest()}  {path}\n" in manifest
                assert sum(item.endswith("/" + recipe) for item in archive.getnames()) == 1
        wrong = {**packages[("debian", "opensc", version)], "version": version + "x"}
        index[("opensc", wrong["version"])] = ("fixture", pins)
        refused("a different OpenSC source version", lambda: tool.archive("0.7.6", [wrong], destination, work))
        pins[f"opensc_{version}.debian.tar.xz"] = "0" * 64
        refused("an OpenSC patch archive different from the build",
                lambda: tool.archive("0.7.6", list(packages.values()), destination, work))


def debian(work: Path) -> None:
    archive, stranger = Signer(work / "archive"), Signer(work / "stranger")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tool.SNAPSHOT_URL = f"http://127.0.0.1:{server.server_address[1]}"

    def collect():
        return tool.debian_files(PACKAGE, tool.debian_index(archive.keyring), archive.keyring, {})

    good, evil = index_of(GOOD), index_of(EVIL)
    served.update({"Sources.xz": good, "InRelease": archive.sign(release_of(good)), "glibc_2.36.orig.tar.xz": GOOD})
    assert collect() == [("glibc_2.36.orig.tar.xz", GOOD)]

    served.update({"Sources.xz": evil, "glibc_2.36.orig.tar.xz": EVIL})
    refused("an index that the signed Release file does not name", collect)
    served["InRelease"] = stranger.sign(release_of(evil))
    refused("a Release file signed with another key", collect)
    served["InRelease"] = release_of(evil).encode()
    refused("a Release file without a signature", collect)
    server.shutdown()


def alpine(work: Path) -> None:
    source = work / "aports"
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.test",
                   "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.test"}

    def run(*arguments: str) -> str:
        return subprocess.check_output(["git", "-C", str(source), *arguments], env=environment, text=True).strip()

    subprocess.run(["git", "init", "--quiet", str(source)], check=True, env=environment)
    (source / "main/tool").mkdir(parents=True)
    patch = b"the patch that Alpine committed\n"
    (source / "main/tool/fix.patch").write_bytes(patch)
    (source / "main/tool/APKBUILD").write_text(
        f'pkgname=tool\nsha512sums="\n{hashlib.sha512(patch).hexdigest()}  fix.patch\n"\n')
    run("add", "main/tool")
    run("commit", "--quiet", "-m", "tool")
    run("config", "uploadpack.allowFilter", "true")
    run("config", "uploadpack.allowAnySHA1InWant", "true")
    package = {"source": "tool", "commit": run("rev-parse", "HEAD"), "release": "3.24"}
    tool.APORTS = source.as_uri()

    def collect(folder: str):
        (work / folder).mkdir()
        return tool.alpine_files(package, tool.aports_repository(work / folder))

    assert dict(collect("honest"))["aports/fix.patch"] == patch
    # The server answers for the committed patch with other content.
    blob = run("rev-parse", "HEAD:main/tool/fix.patch")
    stored = source / ".git/objects" / blob[:2] / blob[2:]
    stored.chmod(0o600)
    other = b"a patch that nobody committed\n"
    stored.write_bytes(zlib.compress(b"blob %d\0" % len(other) + other))
    tool.time.sleep = lambda _: None
    refused("other content under the committed name", lambda: collect("lied-to"))
    refused("a commit that is no object name", lambda: tool.alpine_files({**package, "commit": "HEAD"}, work))


assert tool.SNAPSHOT_URL.startswith("https://") and tool.APORTS.startswith("https://")
assert tool.DISTFILES.startswith("https://")
with tempfile.TemporaryDirectory(dir="/tmp", prefix="os-sources-") as folder:
    opensc(Path(folder))
    debian(Path(folder))
    alpine(Path(folder))
    for home in ("archive", "stranger"):
        subprocess.run(["gpgconf", "--homedir", f"{folder}/{home}", "--kill", "all"], check=False)
print("os-sources self-test passed")
