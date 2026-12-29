#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check public files against the exact upload list saved before publication."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def verify(repo, tag, assets, work):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not re.fullmatch(r"v[0-9][A-Za-z0-9.+-]*", tag):
        raise ValueError("expected a GitHub repository and version tag")
    base = f"https://github.com/{repo}/releases/"
    expected = {}
    for asset in assets:
        name, size, digest = asset["name"], asset["size"], asset["digest"]
        if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", name) or name in expected or size <= 0
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest or "")):
            raise ValueError(f"invalid or duplicate upload metadata for {name!r}")
        expected[name] = (size, digest)

    manifest = "trstctl-compose.yaml"
    if manifest not in expected:
        raise ValueError("release is missing the Compose manifest")
    downloads = [(f"download/{tag}", name) for name in expected]
    for platform in ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"):
        alias = f"trstctl_{platform}.tar.gz"
        archive = f"trstctl_{tag[1:]}_{platform}.tar.gz"
        if alias not in expected or expected[alias] != expected.get(archive):
            raise ValueError(f"{alias} does not match {archive}")
        downloads.append(("latest/download", alias))

    # Neither client inherits a login or a user configuration. Docker still
    # contacts the registry for each immutable reference, even on a cache hit.
    config = work / "docker"
    config.mkdir(mode=0o700)
    # An explicit empty registry entry prevents automatic selection of a
    # workstation's native credential helper when no config exists.
    (config / "config.json").write_text('{"auths":{"ghcr.io":{}}}')
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "DOCKER_CONFIG": str(config)}

    def download(item):
        route, name = item
        url = base + route + "/" + name
        size, digest = expected[name]
        with tempfile.TemporaryDirectory(dir=work) as temp:
            path = Path(temp) / "asset"
            # Public tag and /latest redirects can lag the publish response.
            for delay in (0, 2, 5, 10, 20, 40):
                if delay:
                    time.sleep(delay)
                try:
                    subprocess.run([
                        "curl", "-q", "--silent", "--show-error", "--fail", "--location",
                        "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                        "--max-filesize", str(size), "--output", str(path), url,
                    ], env=env, check=True)
                except subprocess.CalledProcessError:
                    continue
                if path.stat().st_size != size:
                    continue
                h = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        h.update(chunk)
                if "sha256:" + h.hexdigest() == digest:
                    if name == manifest:
                        return json.loads(path.read_bytes())
                    return None
            raise RuntimeError(f"public download missing or wrong size/digest: {url}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(download, downloads))
    # Both guide commands omit the tag. The installer resolves the release
    # landing page with HEAD, independently of the four latest/download URLs.
    for delay in (0, 2, 5):
        if delay:
            time.sleep(delay)
        try:
            latest = subprocess.run([
                "curl", "-q", "--silent", "--show-error", "--fail", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--max-time", "20",
                "--head", "--output", os.devnull, "--write-out", "%{url_effective}", base + "latest",
            ], env=env, check=True, stdout=subprocess.PIPE)
        except subprocess.CalledProcessError:
            continue
        if latest.stdout == (base + "tag/" + tag).encode():
            break
    else:
        raise RuntimeError(f"public releases/latest did not resolve to {repo} tag {tag}")

    model = results[downloads.index((f"download/{tag}", manifest))]
    services = model["services"]
    # The signer and initialization services share the control-plane image.
    images = {service["image"] for service in services.values()}
    required = {services[name]["image"] for name in ("trstctl", "postgres", "nats")}
    prefix = "ghcr.io/" + repo.lower() + "@sha256:"
    if len(required) != 3 or images != required or any(
        not re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", image) for image in images
    ):
        raise ValueError("expected three distinct images pinned to this project's registry")
    # An unqualified pull verifies only the runner's host architecture.
    # Finish with amd64 for the native Ubuntu installer that follows.
    for platform, image in product(("linux/arm64", "linux/amd64"), sorted(images)):
        for delay in (2, 5, 0):
            try:
                subprocess.run(["docker", "pull", "--quiet", "--platform", platform, image],
                               env=env, check=True, stderr=subprocess.PIPE)
                break
            except subprocess.CalledProcessError as err:
                # Retry only an interrupted GHCR read, never a denial or failed integrity check.
                if not delay or not re.search(
                    rb'(Get|Head) "https://ghcr[.]io/(token[?]|v2/)[^"]*": (unexpected )?EOF$',
                    (err.stderr or b"").rstrip(),
                ):
                    raise RuntimeError(f"anonymous image pull failed for {platform} {image}") from err
                print(f"Registry connection closed during pull. Retrying in {delay} seconds.", flush=True)
                time.sleep(delay)
    print(f"{tag}: verified {len(assets)} public assets, four README archive links and three anonymous image pulls on each of linux/amd64 and linux/arm64")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("tag")
    parser.add_argument("assets", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        verify(args.repository, args.tag, json.loads(args.assets.read_bytes()), Path(directory))
