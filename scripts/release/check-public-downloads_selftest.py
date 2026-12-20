#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Prove that private uploads alone cannot pass the public download check."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from unittest.mock import patch


script = Path(__file__).with_name("check-public-downloads.py")
check = runpy.run_path(str(script))["verify"]
repo = "ctlplne/trstctl"
tag = "v1.2.3"
latest = f"https://github.com/{repo}/releases/latest"
landing = f"https://github.com/{repo}/releases/tag/{tag}".encode()
images = ["ghcr.io/" + repo + "@sha256:" + c * 64 for c in "abc"]
services = {name: {"image": images[0]} for name in ("trstctl", "signer", "signer-init", "nats-key", "verdict-key-init")}
services.update({"postgres": {"image": images[1]}, "nats": {"image": images[2]}})
data = {"trstctl-compose.yaml": json.dumps({"services": services}).encode(), "evidence.txt": b"release evidence"}
for os_name in ("darwin", "linux"):
    for arch in ("arm64", "amd64"):
        name = f"{os_name}_{arch}.tar.gz"
        for prefix in ("trstctl_", "trstctl_1.2.3_"):
            data[prefix + name] = name.encode()
assets = [{"name": name, "size": len(value), "digest": "sha256:" + hashlib.sha256(value).hexdigest()}
          for name, value in data.items()]


platforms = ("linux/arm64", "linux/amd64")
all_pulls = [(platform, image) for platform in platforms for image in sorted(images)]


def trial(failure, *, lag=False):
    urls, pulled = [], []

    def run(argv, **kwargs):
        assert set(kwargs["env"]) <= {"HOME", "PATH", "DOCKER_CONFIG"}
        if argv[0] == "curl":
            assert argv[1] == "-q" and "--location" in argv and "--proto-redir" in argv
            url = argv[-1]
            urls.append(url)
            if "--head" in argv:
                assert url == latest and argv[argv.index("--write-out") + 1] == "%{url_effective}"
                assert argv[argv.index("--proto") + 1] == argv[argv.index("--proto-redir") + 1] == "=https"
                assert kwargs["check"] and kwargs["stdout"] == subprocess.PIPE
                if failure == "unavailable landing":
                    raise subprocess.CalledProcessError(22, argv)
                target = landing
                if failure == "wrong project":
                    target = landing.replace(b"/trstctl/", b"/other/")
                if failure == "old landing" or (lag and urls.count(latest) == 1):
                    target = landing.replace(b"v1.2.3", b"v1.2.2")
                return subprocess.CompletedProcess(argv, 0, stdout=target)
            name = url.rsplit("/", 1)[1]
            body = data[name]
            if name == "evidence.txt" and failure == "missing":
                raise subprocess.CalledProcessError(22, argv)
            if (failure == "stale" and "/latest/" in url) or (failure == "corrupt" and name == "evidence.txt"):
                body = b"x" * len(body)
            Path(argv[argv.index("--output") + 1]).write_bytes(body)
        else:
            assert argv[:2] == ["docker", "pull"] and argv[-1] in images
            config = Path(kwargs["env"]["DOCKER_CONFIG"]) / "config.json"
            assert json.loads(config.read_text()) == {"auths": {"ghcr.io": {}}}
            assert argv[2:4] == ["--quiet", "--platform"] and argv[4] in platforms
            if failure == "denied" or (failure == argv[4] and argv[-1] == images[-1]):
                raise subprocess.CalledProcessError(1, argv)
            pulled.append((argv[4], argv[-1]))

    with patch("subprocess.run", side_effect=run), patch("time.sleep"), tempfile.TemporaryDirectory() as tmp:
        try:
            check(repo, tag, assets, Path(tmp))
        except RuntimeError as exc:
            if not failure:
                raise
            if failure in ("unavailable landing", "old landing", "wrong project"):
                assert "releases/latest" in str(exc) and urls.count(latest) > 1
            return
    assert not failure, f"accepted a {failure} public download"
    assert pulled == all_pulls
    assert urls.count(latest) == (2 if lag else 1)
    root = f"https://github.com/{repo}/releases/"
    assert {root + f"download/{tag}/" + name for name in data}.issubset(urls)
    assert {root + "latest/download/" + name for name in data if name.startswith(("trstctl_linux", "trstctl_darwin"))}.issubset(urls)


for scenario in (None, "corrupt", "stale", "missing", "denied", *platforms):
    trial(scenario)
for scenario in ("unavailable landing", "old landing", "wrong project"):
    trial(scenario)
trial(None, lag=True)


def registry_trial(message, recover, attempts):
    pulls = []

    def run(argv, **kwargs):
        if argv[0] == "curl":
            if "--head" in argv:
                assert argv[-1] == latest
                return subprocess.CompletedProcess(argv, 0, stdout=landing)
            Path(argv[argv.index("--output") + 1]).write_bytes(data[argv[-1].rsplit("/", 1)[1]])
            return
        assert argv[:3] == ["docker", "pull", "--quiet"]
        assert set(kwargs["env"]) <= {"HOME", "PATH", "DOCKER_CONFIG"}
        assert argv[3] == "--platform" and argv[4] in platforms
        pulls.append((argv[4], argv[-1]))
        if not recover or len(pulls) < attempts:
            raise subprocess.CalledProcessError(1, argv, stderr=message)

    with patch("subprocess.run", side_effect=run), patch("time.sleep") as sleep, tempfile.TemporaryDirectory() as tmp:
        try:
            check(repo, tag, assets, Path(tmp))
        except RuntimeError:
            if recover:
                raise
        else:
            assert recover, "persistent registry failure must fail publication"
    assert pulls == [all_pulls[0]] * attempts + (all_pulls[1:] if recover else [])
    assert [call.args[0] for call in sleep.call_args_list] == [2, 5][:attempts-1]


eof = b'Error response from daemon: Get "https://ghcr.io/token?service=ghcr.io": EOF\n'
registry_trial(eof, True, 3)
registry_trial(eof, False, 3)
for invalid in (b"denied", b"EOF", eof.replace(b"ghcr.io", b"unrelated.example"),
                eof.replace(b"EOF", b"x509: unknown authority"), b"invalid checksum"):
    registry_trial(invalid, False, 1)
