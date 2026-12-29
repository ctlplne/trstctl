#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearse a release tag on this machine. Run it through rehearse.sh.

From a fresh clone without a tag it builds what the tag build builds, or what
this machine can build of it, in the order of .github/workflows/release.yml,
with keys that exist only during the run. The files go into one folder that a
local web server serves as if it were the release page. Then it takes the way of
a stranger from that address: the one-line installer, the archive, the Linux
packages in containers and Compose, until the console answers.

Nothing can be published from here: the clone has no remote, the environment
holds no token and no login, `gh` is a stand-in that only refuses, images are
loaded into the local Docker engine and never pushed, and no step of the
workflow that uploads is run.

Signing with the owner's identity cannot happen here. A stand-in signs the build
records with a key of this run, and a stand-in verifier checks them. The last
lines name what only the real release can show.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import runpy
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "ctlplne/trstctl"
# The images of the Linux package check (scripts/ci/linux-package-lifecycle.sh).
DEB_IMAGE = "debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75"
RPM_IMAGE = "almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047"
PYTHON_IMAGE = "python:3.12-slim"
JDK_IMAGE = "eclipse-temurin:21-jdk"
PORTS = (8443, 9443, 9444, 19443, 19444)

# Every job of release.yml, in its order, and what only the real release does
# with it. A job that is added there has to be added here.
JOBS = {
    "settings": "reads the owner's real variables and secrets",
    "test": "runs the qualification gates of ci.yml on GitHub",
    "draft-release": "creates the draft release on GitHub",
    "required-checks": "waits for the required checks of the tag's commit",
    "release-evidence": "runs the chaos, vulnerability, npm audit, trust store and embedded PostgreSQL checks",
    "standalone-build": "builds on native Linux amd64 and arm64 and macOS Intel and Apple silicon machines, "
                        "and takes the inventory with Syft",
    "standalone-upload": "checks the four platforms together and uploads them",
    "standalone-provenance": "signs the build record with the workflow's identity (Sigstore)",
    "standalone-install": "installs the signed release on four native machines",
    "cli-client": "uploads the client",
    "cli-client-provenance": "signs its build record",
    "agent-unix": "uploads the host agent",
    "agent-unix-provenance": "signs its build record",
    "os-packages": "builds and checks amd64 packages on an amd64 machine and uploads them",
    "os-packages-provenance": "signs their build record",
    "agent-macos-pkg": "builds the macOS package on a clean runner, without this machine's file attributes",
    "agent-macos-pkg-provenance": "signs its build record",
    "github-action": "uploads the Action archive",
    "github-action-provenance": "signs its build record",
    "hsm-signer-image": "builds amd64 and arm64, pushes, takes its SBOM, signs and tags the image",
    "agent-pkcs11-image": "builds amd64 and arm64, pushes, takes its SBOM, signs and tags the image",
    "compose-data-images": "builds amd64 and arm64, pushes, takes their SBOMs and signs them",
    "image": "builds amd64 and arm64, pushes to GHCR and Docker Hub, takes the SBOM and signs",
    "compose-manifest": "binds the pushed image digests to the Compose file",
    "image-provenance": "signs the build record of the image and the manifests",
    "compose-install": "pulls the public images without a login",
    "os-sources": "reads both platforms of the pushed images",
    "os-sources-provenance": "signs its build record",
    "agent-windows": "builds the MSI with WiX on Windows and signs the program and the installer",
    "windows-agent-provenance": "signs their build record",
    "spire-upstream-authority": "uploads the plugin",
    "spire-upstream-authority-provenance": "signs its build record",
    "terraform-provider": "signs the checksums with the owner's registry key and uploads",
    "terraform-provider-provenance": "signs its build record",
    "python-sdk": "uploads to the release and to PyPI",
    "python-sdk-provenance": "signs its build record",
    "sdk-packages": "uploads the SDK registry",
    "sdk-packages-provenance": "signs its build record",
    "helm-chart": "pushes the chart to GHCR and signs it",
    "helm-chart-provenance": "signs its build record",
    "publish-release": "attaches the chart, checks the draft, publishes it and checks the public downloads",
}


def say(message: str) -> None:
    print(f"\n== {time.strftime('%H:%M:%S')} {message}", flush=True)


def run(args, **options) -> subprocess.CompletedProcess:
    options.setdefault("check", True)
    return subprocess.run([str(a) for a in args], **options)


def output(args, **options) -> str:
    return run(args, capture_output=True, text=True, **options).stdout.strip()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_jobs(workflow: str) -> None:
    jobs = re.findall(r"(?m)^  ([a-z0-9-]+):\n", workflow.split("\njobs:\n", 1)[1])
    if jobs != list(JOBS):
        missing, gone = sorted(set(jobs) - set(JOBS)), sorted(set(JOBS) - set(jobs))
        raise SystemExit(f"release.yml and rehearse.py name different jobs or another order: new {missing}, gone {gone}")


def step_script(workflow: str, job: str, title: str) -> str:
    """The shell of one step of release.yml, run here as the runner would."""
    body = re.search(rf"(?ms)^  {re.escape(job)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", workflow).group(1)
    step = body.split(f"      - name: {title}\n", 1)[1].split("\n      - ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class Rehearsal:
    def __init__(self, tag: str, work: Path, include_uncommitted: bool, skip: set[str]) -> None:
        self.tag, self.version = tag, tag[1:]
        self.work, self.skip = work, skip
        self.clone, self.release, self.keys = work / "src", work / "release", work / "keys"
        self.failures: list[str] = []
        self.notes: list[str] = []
        self.images: dict[str, str] = {}
        for folder in (self.release, self.keys, work / "home", work / "tmp", work / "bin", work / "docker"):
            folder.mkdir(parents=True, exist_ok=True)
        self.keys.chmod(0o700)
        self.fresh_clone(include_uncommitted)
        self.env = self.tokenless_environment()
        self.commit = output(["git", "rev-parse", "HEAD"], cwd=self.clone)

    # --- the place to build in -------------------------------------------

    def fresh_clone(self, include_uncommitted: bool) -> None:
        dirty = [line for line in output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=ROOT)
                 .splitlines() if not line.endswith("web/node_modules")]
        if dirty and not include_uncommitted:
            raise SystemExit("this checkout has uncommitted files; commit them, or a release would not hold them:\n"
                             + "\n".join(dirty[:20]))
        run(["git", "clone", "--quiet", "--no-local", "--no-tags", ROOT, self.clone])
        run(["git", "remote", "remove", "origin"], cwd=self.clone)
        self.dirty = bool(dirty)
        if dirty:
            self.notes.append(f"REHEARSED WITH UNCOMMITTED FILES ({len(dirty)}): the commit named in the files "
                              "does not hold them, and the source archive is that commit")
            names = run(["git", "ls-files", "-z", "--modified", "--others", "--exclude-standard"], cwd=ROOT,
                        capture_output=True).stdout.decode().split("\0")
            for name in filter(None, names):
                source = ROOT / name
                if name == "web/node_modules" or not source.is_file():
                    continue
                (self.clone / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, self.clone / name)

    def tokenless_environment(self) -> dict[str, str]:
        """An environment made from nothing: no token, no login, no agent."""
        gh = self.work / "bin/gh"  # in front of any real one
        gh.write_text("#!/bin/sh\necho 'the rehearsal holds no token and publishes nothing' >&2\nexit 97\n")
        gh.chmod(0o755)
        go = output(["go", "env", "GOMODCACHE", "GOCACHE"]).splitlines()
        # The toolchain that go.mod pins, as the workflow sets it up: the pinned
        # digests of the release only come out of that one.
        pinned = re.search(r"(?m)^toolchain (\S+)$", (self.clone / "go.mod").read_text()).group(1)
        goroot = output(["go", "env", "GOROOT"], cwd=self.clone, env={**os.environ, "GOTOOLCHAIN": pinned})
        host = output(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
        config = self.work / "docker"
        (config / "config.json").write_text('{"auths":{}}\n')
        plugins = Path.home() / ".docker/cli-plugins"
        # A step that keeps only HOME and PATH still has to find docker compose.
        for folder in (config, self.work / "home/.docker"):
            folder.mkdir(exist_ok=True)
            if plugins.is_dir() and not (folder / "cli-plugins").exists():
                (folder / "cli-plugins").symlink_to(plugins)
        env = {
            "PATH": f"{self.work / 'bin'}:{goroot}/bin:{os.environ['PATH']}",
            "HOME": str(self.work / "home"), "TMPDIR": str(self.work / "tmp"), "LANG": "C.UTF-8",
            "GOMODCACHE": go[0], "GOCACHE": go[1], "GOFLAGS": os.environ.get("GOFLAGS", ""), "GOTOOLCHAIN": "local",
            "DOCKER_HOST": host, "DOCKER_CONFIG": str(config), "GIT_CONFIG_GLOBAL": os.devnull,
            "npm_config_cache": str(self.work / "npm-cache"),
            # macOS tar would add an AppleDouble file beside each file it packs.
            "COPYFILE_DISABLE": "1",
        }
        if os.environ.get("TRSTCTL_NFPM"):
            env["TRSTCTL_NFPM"] = os.environ["TRSTCTL_NFPM"]
        return env

    def sh(self, script: str, **extra) -> None:
        run(["bash", "-c", "set -euo pipefail\n" + script], cwd=self.clone, env={**self.env, **extra})

    def attempt(self, what: str, action) -> bool:
        say(what)
        try:
            action()
            return True
        except (subprocess.CalledProcessError, OSError, RuntimeError, ValueError) as err:
            self.failures.append(f"{what}: {err}")
            print(f"FAIL {what}: {err}", flush=True)
            return False

    # --- keys that exist only during the run -----------------------------

    def make_keys(self) -> None:
        pair = lambda name: (self.keys / f"{name}.key", self.keys / f"{name}.pub")  # noqa: E731
        self.license_key, license_pub = pair("license")
        run(["go", "run", "./cmd/trstctl-license", "gen-key", "--private-key", self.license_key,
             "--public-key", license_pub], cwd=self.clone, env=self.env, capture_output=True)
        self.license_b64 = base64.b64encode(license_pub.read_bytes()).decode()
        agent_key, agent_pub = pair("agent")
        run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", agent_key])
        run(["openssl", "pkey", "-in", agent_key, "-pubout", "-out", agent_pub])
        self.agent_key = agent_key
        self.agent_b64 = base64.b64encode(agent_pub.read_bytes()).decode()
        self.record_key, self.record_pub = pair("record")
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.record_key])
        run(["openssl", "ec", "-in", self.record_key, "-pubout", "-out", self.record_pub], capture_output=True)
        self.env.update(LICENSE_KEYS_B64=self.license_b64, AGENT_RELEASE_PUBLIC_KEY_B64=self.agent_b64)

    def attest(self, name: str, files: list[Path]) -> None:
        """The stand-in for the signed build record of one publisher."""
        statement = {"_type": "https://in-toto.io/Statement/v0.1", "tag": self.tag,
                     "predicateType": "rehearsal", "subject": [
                         {"name": f.name, "digest": {"sha256": sha256(f)}} for f in files]}
        payload = json.dumps(statement, sort_keys=True).encode()
        signature = run(["openssl", "dgst", "-sha256", "-sign", self.record_key], input=payload,
                        capture_output=True).stdout
        envelope = {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(payload).decode(),
                    "signatures": [{"sig": base64.b64encode(signature).decode()}]}
        (self.release / f"{name}.intoto.jsonl").write_text(json.dumps(envelope) + "\n")

    def collect(self, folder: str) -> list[Path]:
        """Move a job's output into the release folder, as its upload would."""
        taken = []
        for path in sorted((self.clone / folder).iterdir()):
            if path.is_file():
                shutil.copyfile(path, self.release / path.name)
                taken.append(self.release / path.name)
        if not taken:
            raise RuntimeError(f"{folder} holds no file")
        return taken

    # --- the jobs, in the order of release.yml ---------------------------

    def settings(self) -> None:
        self.sh('scripts/release/check-owner-settings.py "$TAG"', TAG=self.tag,
                TRSTCTL_LICENSE_KEYS_B64=self.license_b64, AGENT_RELEASE_PRIVATE_KEY=self.agent_key.read_text())
        for name, command in (
                ("the paid code list", "go run ./tools/paidcode -release"),
                ("the installer that the guides pin",
                 f'python3 -I scripts/release/check-public-installers.py {REPOSITORY} {self.tag} --check-guides'),
                ("the release evidence",
                 f'python3 scripts/usability/verify-release-evidence.py --release-notes-text "trstctl {self.tag}"')):
            self.attempt(f"settings: {name} (stops the tag when it fails)", lambda c=command: self.sh(c))

    def standalone(self) -> None:
        platform = "_".join(output(["go", "env", "GOHOSTOS", "GOHOSTARCH"]).split())
        self.platform = platform
        prefix = f"trstctl_{self.version}_{platform}"
        self.sh(f'python3 scripts/release/standalone-bundle.py {self.tag} {platform} dist/standalone')
        folder = self.clone / "dist/standalone"
        # Always apply the release archive checks, even on a host without Syft.
        checker = runpy.run_path(str(self.clone / "scripts/release/standalone-inventory.py"))
        names = checker["archive_hashes"](folder / f"{prefix}.tar.gz", platform)
        if shutil.which("syft", path=self.env["PATH"]):
            with tempfile.TemporaryDirectory(dir=self.work / "tmp") as tmp:
                self.sh('mkdir "$SCAN"\n'
                        'tar -xzf "dist/standalone/$PREFIX.tar.gz" -C "$SCAN"\n'
                        'syft scan "dir:$SCAN" -o cyclonedx-json > "dist/standalone/$PREFIX.cdx.json"\n'
                        'cd dist/standalone\n'
                        'python3 ../../scripts/release/standalone-inventory.py "$TAG" "$PLATFORM" "$COMMIT" "$PREFIX"',
                        SCAN=str(Path(tmp) / "standalone-inventory"), SYFT_CHECK_FOR_APP_UPDATE="false",
                        TAG=self.tag, PLATFORM=platform, COMMIT=self.commit, PREFIX=prefix)
        else:
            self.notes.append("Syft unavailable. The installer used a stand-in inventory after archive validation.")
            inventory = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                         "metadata": {"component": {"name": "trstctl", "version": self.tag}},
                         "components": [{"type": "application", "name": n} for n in names]}
            (folder / f"{prefix}.cdx.json").write_text(json.dumps(inventory) + "\n")
        (folder / f"{prefix}_SHA256SUMS").write_text("".join(
            f"{sha256(folder / name)}  {name}\n" for name in (f"{prefix}.tar.gz", f"{prefix}.cdx.json")))
        self.sh('python3 scripts/release/intel-macos-verifier.py dist/standalone')
        shutil.copyfile(folder / f"{prefix}.tar.gz", folder / f"trstctl_{platform}.tar.gz")
        self.attest("trstctl-standalone", self.collect("dist/standalone"))

    def client_and_agents(self) -> None:
        self.sh(f'scripts/release/cli-assets.sh {self.tag} dist/cli')
        self.attest("trstctl-cli", self.collect("dist/cli"))
        self.sh(f'scripts/release/agent-assets.sh {self.tag} dist/agent')
        self.attest("trstctl-agent-unix", self.collect("dist/agent"))

    def linux_packages(self) -> None:
        if "TRSTCTL_NFPM" not in self.env:
            self.sh(f'TRSTCTL_NFPM_INSTALL_DIR="{self.work}/nfpm" scripts/release/install-nfpm.sh')
            self.env["TRSTCTL_NFPM"] = str(self.work / "nfpm/nfpm")
        self.sh(f'scripts/release/os-packages.sh {self.tag} dist/os-packages',
                AGENT_RELEASE_KEY_FILE=str(self.agent_key), TRSTCTL_REQUIRE_AGENT_KEY="1")
        self.attest("trstctl-os-packages", self.collect("dist/os-packages"))
        arch = output(["go", "env", "GOHOSTARCH"])
        prior = self.work / "prior"
        self.sh(f'TRSTCTL_PKG_ARCHES={arch} TRSTCTL_PKG_PRIOR=1 scripts/release/os-packages.sh {self.tag} "{prior}"')
        self.sh(f'scripts/ci/linux-package-lifecycle.sh dist/os-packages "{prior}" {self.version}')

    def macos_package(self) -> None:
        if sys.platform != "darwin":
            self.notes.append("no macOS package: it is built on a Mac")
            return
        self.sh(f'scripts/release/macos-pkg.sh {self.tag} dist/macos-pkg')
        self.attest("trstctl-agent-macos", self.collect("dist/macos-pkg"))

    def action_archive(self) -> None:
        self.sh(f'scripts/release/github-action-assets.sh {self.tag} dist/github-action')
        self.attest("trstctl-github-action", self.collect("dist/github-action"))

    def docker_build(self, name: str, dockerfile: str, *arguments: str, target: str = "") -> None:
        reference = f"rla-release/trstctl:{name}"
        command = ["docker", "buildx", "build", "--load", "--provenance=false", "-f", dockerfile, "-t", reference]
        for argument in arguments:
            command += ["--build-arg", argument]
        if target:
            command += ["--target", target]
        run([*command, "."], cwd=self.clone, env=self.env)
        self.images[name] = reference

    def build_images(self) -> None:
        version = [f"VERSION={self.tag}", f"COMMIT={self.commit}"]
        go = re.search(r"(?m)^toolchain go(\S+)$", (self.clone / "go.mod").read_text()).group(1)
        pins = dict(line.split("=", 1) for line in (self.clone / ".github/base-image-digests.env").read_text()
                    .splitlines() if "=" in line and not line.startswith("#"))
        key = "GOLANG_" + go.replace(".", "_") + "_BOOKWORM"
        bases = [f"BUILD_IMAGE=golang:{go}-bookworm@{pins[key]}",
                 f"BASE_IMAGE=debian:bookworm-slim@{pins['DEBIAN_BOOKWORM_SLIM']}"]
        self.docker_build("signer-hsm", "deploy/docker/Dockerfile.signer-hsm", *bases, *version,
                          f"LICENSE_KEYS_B64={self.license_b64}")
        self.docker_build("agent-hsm", "deploy/docker/Dockerfile.agent-pkcs11", *bases, *version,
                          f"AGENT_RELEASE_PUBLIC_KEY_B64={self.agent_b64}")
        for service in ("postgres", "nats"):
            self.docker_build(service, f"deploy/docker/Dockerfile.{service}", *version)
        self.docker_build("control", "deploy/docker/Dockerfile", f"VERSION={self.tag}", f"COMMIT={self.commit[:12]}",
                          f"DATE={output(['git', 'show', '-s', '--format=%cI', 'HEAD'], cwd=self.clone)}",
                          f"LICENSE_KEYS_B64={self.license_b64}", f"AGENT_RELEASE_PUBLIC_KEY_B64={self.agent_b64}",
                          target="release")
        self.image_size()

    def image_size(self) -> None:
        container = output(["docker", "create", self.images["control"]], env=self.env)
        try:
            with subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE, env=self.env) as export:
                size = sum(len(chunk) for chunk in iter(lambda: export.stdout.read(1 << 20), b""))
        finally:
            run(["docker", "rm", container], env=self.env, capture_output=True)
        limit = int(re.search(r'MAX_IMAGE_BYTES: "(\d+)"', self.workflow).group(1))
        print(f"control plane image: {size} bytes of {limit}")
        if size > limit:
            raise RuntimeError(f"the image is over its size budget: {size} > {limit}")

    def compose_manifest(self) -> None:
        identity = {name: output(["docker", "image", "inspect", "--format", "{{.Id}}", self.images[name]],
                                 env=self.env) for name in ("control", "postgres", "nats")}
        rendered = output(["python3", "scripts/release/render-eval-compose.py", f"ghcr.io/{REPOSITORY}",
                           identity["control"], identity["postgres"], identity["nats"]], cwd=self.clone, env=self.env)
        # The one change against a release: the images are the local ones.
        local = rendered.replace(f"ghcr.io/{REPOSITORY}@", "rla-release/trstctl@")
        (self.release / "trstctl-compose.yaml").write_text(local + "\n")
        self.attest("trstctl-container-and-manifest", [self.release / "trstctl-compose.yaml"])

    def image_sources(self) -> None:
        self.sh(f'scripts/release/os-sources.py {self.tag} dist/os-sources ' + " ".join(self.images.values()))
        self.attest("trstctl-os-sources", self.collect("dist/os-sources"))

    def windows_agent(self) -> None:
        self.sh(f'make dist-windows DIST_DIR=dist/windows VERSION={self.tag} COMMIT={self.commit}')
        exe, legal = (self.clone / "dist/windows" / n
                      for n in ("trstctl-agent.exe", "trstctl-agent-windows-licenses.zip"))
        for path in (exe, legal, self.clone / "dist/windows/SHA256SUMS"):
            shutil.copyfile(path, self.release / path.name)
        self.attest("trstctl-agent-windows", [self.release / n for n in
                                              (exe.name, legal.name, "SHA256SUMS")])
        self.notes.append("no Windows installer: WiX runs on Windows only")

    def spire_plugin(self) -> None:
        # The build step checks that the checkout is the tag's commit. There is
        # no tag, so that one question is answered with this commit.
        unchanged = '[[ "$*" == "diff --quiet HEAD --" ]]; then :; elif ' if self.dirty else ""
        tag_answer = f'git() {{ if {unchanged}[[ "$*" == "rev-parse --verify refs/tags/"* ]]; then ' \
                     'command git rev-parse HEAD; else command git "$@"; fi; }\n'
        for title in ("Build the plugin (linux amd64 + arm64, reproducible flags)",
                      "Package the license files of the plugin"):
            self.sh(tag_answer + step_script(self.workflow, "spire-upstream-authority", title),
                    GITHUB_REF_NAME=self.tag, GITHUB_REF_TYPE="tag")
        self.attest("trstctl-spire-upstream-authority", self.collect("dist/spire"))

    def terraform_provider(self) -> None:
        # GnuPG's sockets need a short path, so its folders are made under /tmp.
        short = Path(tempfile.mkdtemp(prefix="trg", dir="/tmp"))
        home = short / "gpg"
        home.mkdir(mode=0o700)
        options = ["gpg", "--homedir", home, "--batch", "--quiet", "--passphrase", "", "--pinentry-mode", "loopback"]
        run([*options, "--quick-gen-key", "rehearsal <rehearsal@invalid>", "rsa3072", "sign", "1d"],
            capture_output=True)
        key = output([*options, "--armor", "--export-secret-keys"])
        run(["gpgconf", "--homedir", home, "--kill", "all"], check=False)
        self.sh(f'scripts/release/terraform-registry-assets.sh {self.version} dist/terraform --github-release',
                TERRAFORM_GPG_PRIVATE_KEY=key, TMPDIR=str(short))
        shutil.rmtree(short, ignore_errors=True)
        self.attest("terraform-provider-trstctl", self.collect("dist/terraform"))

    def python_sdk(self) -> None:
        project = self.clone / "clients/sdk/python/pyproject.toml"
        project.write_text(re.sub(r'(?m)^version = "[^"]*"', f'version = "{self.version}"', project.read_text()))
        self.sh(f'scripts/release/legal-files.sh {self.tag} dist/python-legal --client --source-only\n'
                'cp dist/python-legal/LICENSE clients/sdk/python/LICENSE\n'
                'cp dist/python-legal/SOURCE.txt clients/sdk/python/NOTICE.source.txt\n'
                'mkdir -p dist/python')
        run(["docker", "run", "--rm", "--name", f"rla-python-{os.getpid()}",
             "-v", f"{self.clone}:/src", "-w", "/src", PYTHON_IMAGE, "bash", "-ec",
             "python3 -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps "
             "-r scripts/release/python-sdk-release-requirements.txt\n"
             "python3 -m build --no-isolation --outdir dist/python clients/sdk/python\n"
             "python3 -m twine check dist/python/*"],
            env=self.env)
        self.attest("trstctl-python-sdk", self.collect("dist/python"))

    def java_tools(self) -> None:
        """javac and jar from the official JDK image, where the host has none."""
        if subprocess.run(["javac", "-version"], capture_output=True, env=self.env).returncode == 0:
            return
        for tool in ("javac", "jar"):
            script = self.work / "bin" / tool
            script.write_text(JAVA_SHIM.format(image=JDK_IMAGE, tool=tool, work=str(self.work)))
            script.chmod(0o755)
        self.notes.append(f"javac and jar ran from the {JDK_IMAGE} image")

    def sdk_packages(self) -> None:
        self.java_tools()
        self.sh('npm --prefix clients/sdk/typescript ci --no-audit --no-fund >/dev/null\n'
                f'TRSTCTL_REQUIRE_JAVA_SDK=1 scripts/release/sdk-packages.sh {self.version} dist/sdk-registry\n'
                '(cd dist/sdk-registry && shasum -a 256 -c SHA256SUMS)\n'
                f'mkdir -p dist/sdk && tar -C dist -czf dist/sdk/trstctl-sdk-registry_{self.version}.tar.gz sdk-registry')
        self.attest("trstctl-sdk-packages", self.collect("dist/sdk"))

    def helm_chart(self) -> None:
        self.sh(f'scripts/release/helm-chart-assets.sh {self.tag} dist/helm')
        self.attest("trstctl-helm-chart", self.collect("dist/helm"))

    def table(self) -> None:
        command = ["python3", "scripts/release/artifact-manifest.py", self.release,
                   "--out", self.work / "manifest.json", "--commit", self.commit]
        for name, reference in self.images.items():
            command += ["--image", f"{name}={reference}"]
        run(command, cwd=self.clone, env=self.env)

    def license_states(self) -> None:
        command = ["scripts/ci/license-rehearsal.py", "--test-key", self.license_key,
                   "--archive", self.release / f"trstctl_{self.version}_{self.platform}.tar.gz",
                   "--package", self.release / f"trstctl_{self.version}_{output(['go', 'env', 'GOHOSTARCH'])}.deb"]
        for name in ("control", "signer-hsm", "agent-hsm"):
            if name in self.images:
                command += ["--image", f"{name}={self.images[name]}"]
        run(command, cwd=self.clone, env=self.env)

    # --- the way of a stranger -------------------------------------------

    def serve(self) -> None:
        """The release page, on this machine, over TLS with a certificate of the run."""
        key, cert = self.keys / "web.key", self.keys / "web.pem"
        run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", cert, "-addext",
             "subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1"], capture_output=True)
        self.cert = cert
        page = f"/{REPOSITORY}/releases"
        release, web, tag = self.release, self.work / "web", self.tag

        class Page(http.server.SimpleHTTPRequestHandler):
            def translate_path(self, path: str) -> str:
                name = path.split("?")[0].rsplit("/", 1)[-1]
                if path.startswith(f"{page}/download/{tag}/"):
                    return str(release / name)
                return str(web / name)

            def do_HEAD(self):  # noqa: N802
                return self.latest() or super().do_HEAD()

            def do_GET(self):  # noqa: N802
                return self.latest() or super().do_GET()

            def latest(self) -> bool:
                if self.path == f"{page}/latest":
                    self.send_response(302)
                    self.send_header("Location", f"{page}/tag/{tag}")
                    self.end_headers()
                    return True
                if self.path == f"{page}/tag/{tag}":
                    self.send_response(200)
                    self.end_headers()
                    return True
                return False

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"https://localhost:{self.server.server_address[1]}"

    def stranger_files(self) -> None:
        """The installer as published, with the public addresses pointed here."""
        web = self.work / "web"
        web.mkdir(exist_ok=True)
        verifier = web / f"slsa-verifier-v0.1.2-{self.platform.replace('_', '-')}"
        verifier.write_text(VERIFIER.replace("@PUBLIC_KEY@", self.record_pub.read_text()))
        verifier.chmod(0o755)
        if self.platform == "darwin_amd64":  # the installer takes this one from the release page
            shutil.copyfile(verifier, self.release / verifier.name)
        shutil.copyfile(self.clone / "scripts/verify-release-artifact.sh", web / "verify-release-artifact.sh")
        shutil.copyfile(verifier, self.work / "bin/slsa-verifier")
        (self.work / "bin/slsa-verifier").chmod(0o755)
        text = (self.clone / "scripts/install-standalone.sh").read_text()
        changes = (
            ("project=https://github.com/ctlplne/trstctl\n", f"project={self.base}/{REPOSITORY}\n"),
            ('"https://github.com/slsa-framework/verifier/releases/download/v0.1.2/$verifier"',
             f'"{self.base}/web/$verifier"'),
            ('"https://raw.githubusercontent.com/ctlplne/trstctl/$policy_revision/scripts/verify-release-artifact.sh"',
             f'"{self.base}/web/verify-release-artifact.sh"'),
        )
        for old, new in changes:
            if text.count(old) != 1:
                raise RuntimeError(f"the installer no longer holds {old.strip()}")
            text = text.replace(old, new)
        text, count = re.subn(r"echo [0-9a-f]{64} ;;", f"echo {sha256(verifier)} ;;", text)
        if count != 4:
            raise RuntimeError("the installer no longer pins four verifiers")
        (web / "install-standalone.sh").write_text(text)

    def stranger_env(self, home: str) -> dict[str, str]:
        folder = self.work / home
        folder.mkdir(exist_ok=True)
        folder.chmod(0o700)
        return {**{k: v for k, v in self.env.items() if not k.startswith(("LICENSE", "AGENT"))},
                "HOME": str(folder), "CURL_CA_BUNDLE": str(self.cert), "NO_PROXY": "localhost,127.0.0.1"}

    def one_liner(self, mode: str) -> str:
        return (f'installer=$(curl -fsSL --proto "=https" --proto-redir "=https" "{self.base}/web/install-standalone.sh") '
                f'&& bash -c "$installer" -- {mode} "{self.tag}"')

    def console_answers(self, address: str, trust: Path, process: subprocess.Popen | None, log: Path) -> None:
        deadline = time.time() + 420
        while time.time() < deadline:
            if process and process.poll() is not None:
                break
            if trust.is_file():
                health = subprocess.run(["curl", "-fsS", "--max-time", "5", "--cacert", trust,
                                         f"{address}/healthz"], capture_output=True, text=True)
                if health.returncode == 0 and '"ok"' in health.stdout:
                    page = output(["curl", "-fsS", "--max-time", "10", "--cacert", trust, f"{address}/"])
                    if "<div id=" not in page:
                        raise RuntimeError("the address answers, but not with the console")
                    print(f"the console answers at {address}")
                    return
            time.sleep(2)
        tail = log.read_text(errors="replace")[-3000:] if log.is_file() else ""
        raise RuntimeError(f"the console did not answer at {address}\n{tail}")

    def started(self, command: list, env: dict, cwd: Path, log: Path, address: str, trust: Path, after) -> None:
        with log.open("wb") as stream:
            process = subprocess.Popen(command, env=env, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                                       start_new_session=True)
        try:
            self.console_answers(address, trust, process, log)
            after()
        finally:
            for signum in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(process.pid, signum)
                    process.wait(timeout=60)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    continue
            time.sleep(2)

    def installer_way(self) -> None:
        env = self.stranger_env("stranger")
        if sys.platform == "darwin":
            # What the installer asks on a Mac, answered for this evaluation.
            env["TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX"] = "true"
        root = Path(env["HOME"]) / ".local/share/trstctl"

        def setup_link() -> None:
            link = output([root / "bin/trstctl", "setup-link"], cwd=root / "evaluation", env=env)
            if not re.search(r"(?m)^https://(127\.0\.0\.1|localhost):8443/setup#code=\S+", link):
                raise RuntimeError("no setup link for the first administrator")
            print("the installer's evaluation gives a setup link")

        self.started(["bash", "-c", self.one_liner("--start")], env, Path(env["HOME"]), self.work / "installer.log",
                     "https://localhost:8443", root / "evaluation/data/tls/internal-server.crt", setup_link)

    def archive_way(self) -> None:
        env = self.stranger_env("archive")
        home = Path(env["HOME"])
        prefix = f"trstctl_{self.version}_{self.platform}"
        for name in (f"{prefix}.tar.gz", f"{prefix}.cdx.json", f"{prefix}_SHA256SUMS", "trstctl-standalone.intoto.jsonl"):
            run(["curl", "-fsSLO", f"{self.base}/{REPOSITORY}/releases/download/{self.tag}/{name}"], cwd=home, env=env)
        run(["bash", self.clone / "scripts/verify-release-artifact.sh", self.tag, "trstctl-standalone.intoto.jsonl",
             f"{prefix}.tar.gz", f"{prefix}.cdx.json", f"{prefix}_SHA256SUMS"], cwd=home, env=env)
        run(["shasum", "-a", "256", "-c", f"{prefix}_SHA256SUMS"], cwd=home, env=env)
        run(["tar", "-xzf", f"{prefix}.tar.gz"], cwd=home, env=env)
        if sys.platform == "darwin":
            env["TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX"] = "true"
        self.started([home / "trstctl"], env, home, self.work / "archive.log", "https://localhost:8443",
                     home / "data/tls/internal-server.crt", lambda: None)

    def package_way(self, family: str) -> None:
        arch = output(["go", "env", "GOHOSTARCH"])
        package = f"trstctl_{self.version}_{arch}.deb" if family == "deb" else \
            f"trstctl-{self.version}-1.{ {'amd64': 'x86_64', 'arm64': 'aarch64'}[arch]}.rpm"
        source = self.base.replace("localhost", "host.docker.internal") + f"/{REPOSITORY}/releases/download/{self.tag}"
        sums = f"trstctl-packages_{self.version}_SHA256SUMS"
        prepare, install = {
            "deb": ("apt-get update -qq && apt-get install -y -qq curl >/dev/null", "dpkg -i"),
            "rpm": ("command -v curl >/dev/null", "rpm -i"),
        }[family]
        script = f"""
            set -eu
            {prepare}
            cd /tmp
            for name in {package} {sums}; do curl -fsSL --cacert /web.pem -O "{source}/$name"; done
            sha256sum -c --ignore-missing {sums}
            {install} {package}
            install -d -m 0700 -o trstctl -g trstctl /var/cache/trstctl /var/lib/trstctl
            cd /var/lib/trstctl
            su trstctl -s /bin/sh -c 'HOME=/var/lib/trstctl TRSTCTL_BUNDLED_PG_CACHE_ROOT=/var/cache/trstctl \\
              /usr/bin/trstctl >/tmp/trstctl.log 2>&1 &'
            for attempt in $(seq 1 210); do
              if curl -fsSk --max-time 5 https://localhost:8443/healthz 2>/dev/null | grep -q '"ok"'; then
                curl -fsSk https://localhost:8443/ | grep -q '<div id='
                echo "the console answers in the {family} container"
                exit 0
              fi
              sleep 2
            done
            tail -40 /tmp/trstctl.log
            exit 1
        """
        run(["docker", "run", "--rm", "--name", f"rla-{family}-{os.getpid()}", "-v", f"{self.cert}:/web.pem:ro",
             "--add-host", "host.docker.internal:host-gateway", DEB_IMAGE if family == "deb" else RPM_IMAGE,
             "bash", "-c", script], env=self.env)

    def compose_way(self) -> None:
        env = self.stranger_env("compose-user")
        root = Path(env["HOME"]) / ".local/share/trstctl/compose"
        try:
            run(["bash", "-c", self.one_liner("--compose")], cwd=env["HOME"], env=env)
            trust = self.work / "compose.crt"
            run(["docker", "compose", "cp", "trstctl:/public-trust/control-plane.crt", trust], cwd=root, env=env)
            self.console_answers("https://localhost:8443", trust, None, self.work / "none")
            version = output(["docker", "compose", "exec", "-T", "trstctl", "/usr/local/bin/trstctl", "--version"],
                             cwd=root, env=env)
            if not version.startswith(f"trstctl {self.tag} (commit {self.commit[:12]},"):
                raise RuntimeError(f"the running control plane names another release: {version}")
            link = output(["docker", "compose", "exec", "-T", "trstctl", "/usr/local/bin/trstctl", "setup-link"],
                          cwd=root, env=env)
            if "/setup#code=" not in link:
                raise RuntimeError("no setup link for the first administrator")
            print("Compose gives a setup link")
        finally:
            if (root / "compose.yaml").is_file():
                run(["docker", "compose", "down", "--volumes"], cwd=root, env=env, check=False)

    # --- all of it ---------------------------------------------------------

    def free_ports(self) -> None:
        for port in PORTS:
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    raise SystemExit(f"port {port} is in use; the rehearsal starts an evaluation on it")

    def run_all(self) -> int:
        self.workflow = (self.clone / ".github/workflows/release.yml").read_text()
        check_jobs(self.workflow)
        self.free_ports()
        self.make_keys()
        steps = (
            ("settings", "settings", self.settings),
            ("release-evidence: license keys", "settings",
             lambda: self.sh("python3 scripts/release/check-license-keys.py --require")),
            ("standalone-build", "standalone", self.standalone),
            ("cli-client and agent-unix", "client", self.client_and_agents),
            ("os-packages", "packages", self.linux_packages),
            ("agent-macos-pkg", "macos", self.macos_package),
            ("github-action", "action", self.action_archive),
            ("hsm-signer-image, agent-pkcs11-image, compose-data-images, image", "images", self.build_images),
            ("compose-manifest", "images", self.compose_manifest),
            ("os-sources", "os-sources", self.image_sources),
            ("agent-windows", "windows", self.windows_agent),
            ("spire-upstream-authority", "spire", self.spire_plugin),
            ("terraform-provider", "terraform", self.terraform_provider),
            ("python-sdk", "python", self.python_sdk),
            ("sdk-packages", "sdk", self.sdk_packages),
            ("helm-chart", "helm", self.helm_chart),
            ("the table of all artifacts", "table", self.table),
            ("the license states on the finished files", "license", self.license_states),
        )
        for name, key, action in steps:
            if key not in self.skip:
                self.attempt(name, action)
        ways = (("stranger: the one-line installer", "installer", self.installer_way),
                ("stranger: the archive", "archive", self.archive_way),
                ("stranger: the deb package", "deb", lambda: self.package_way("deb")),
                ("stranger: the rpm package", "rpm", lambda: self.package_way("rpm")),
                ("stranger: Compose", "compose", self.compose_way))
        if any(key not in self.skip for _, key, _ in ways):
            self.serve()
            try:
                if self.attempt("the release page", self.stranger_files):
                    for name, key, action in ways:
                        if key not in self.skip:
                            self.attempt(name, action)
            finally:
                self.server.shutdown()
        return self.report()

    def report(self) -> int:
        say("what only the real release can show, job by job of release.yml")
        for job, what in JOBS.items():
            print(f"  {job}: {what}")
        for note in self.notes:
            print(f"NOTE {note}")
        if self.skip:
            print(f"NOTE skipped on request: {', '.join(sorted(self.skip))}")
        for failure in self.failures:
            print(f"FAIL {failure.splitlines()[0]}")
        print(f"rehearsal of {self.tag}: {'FAIL' if self.failures else 'OK'}")
        return 1 if self.failures else 0

    def clean_up(self) -> None:
        """Remove the throwaway keys and the images of this run."""
        shutil.rmtree(self.keys, ignore_errors=True)
        for reference in self.images.values():
            subprocess.run(["docker", "image", "rm", "--no-prune", reference], capture_output=True, env=self.env)


# The stand-in for slsa-verifier: it checks the signature of the run's key, the
# tag and the digest of every file it is asked about.
VERIFIER = '''#!/usr/bin/env python3
import base64, hashlib, json, subprocess, sys, tempfile
args = sys.argv[1:]
tag = next(a.split(":", 1)[1] for a in args if a.startswith("expected_tag:"))
record, *files = args[args.index("--") + 1:]
envelope = json.loads(open(record).readline())
payload = base64.b64decode(envelope["payload"])
with tempfile.TemporaryDirectory() as tmp:
    open(tmp + "/key", "w").write("""@PUBLIC_KEY@""")
    open(tmp + "/sig", "wb").write(base64.b64decode(envelope["signatures"][0]["sig"]))
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", tmp + "/key", "-signature", tmp + "/sig"],
                   input=payload, check=True, capture_output=True)
statement = json.loads(payload)
if statement["tag"] != tag:
    sys.exit("the build record is of another tag")
named = {s["name"]: s["digest"]["sha256"] for s in statement["subject"]}
for path in files:
    if named.get(path.rsplit("/", 1)[-1]) != hashlib.sha256(open(path, "rb").read()).hexdigest():
        sys.exit(path + " is not in the build record")
print("stand-in verifier: the files fit the record of " + tag)
'''


# javac or jar in a container that sees the folders its arguments name.
JAVA_SHIM = '''#!/usr/bin/env python3
import os, sys
folders = {{{work!r}}} | {{os.path.dirname(a.lstrip("@")) for a in sys.argv[1:] if a.lstrip("@").startswith("/")}}
mounts = [part for folder in sorted(folders) for part in ("-v", folder + ":" + folder)]
os.execvp("docker", ["docker", "run", "--rm", "--name", "rla-{tool}-" + str(os.getpid()), *mounts,
                     "-w", os.getcwd(), "{image}", "{tool}", *sys.argv[1:]])
'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version", help="the version to rehearse, such as v1.2.3")
    parser.add_argument("--work", type=Path, required=True, help="an empty folder for everything the run makes")
    parser.add_argument("--include-uncommitted", action="store_true",
                        help="for working on the rehearsal itself; a release holds committed files only")
    parser.add_argument("--skip", default="", help="steps to leave out, by name, comma separated; the report names them")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", args.version):
        parser.error("use a version tag such as v1.2.3")
    work = args.work.resolve()
    if work.exists() and any(work.iterdir()):
        parser.error(f"{work} is not empty")
    work.mkdir(parents=True, exist_ok=True)
    rehearsal = Rehearsal(args.version, work, args.include_uncommitted, set(filter(None, args.skip.split(","))))
    try:
        return rehearsal.run_all()
    finally:
        rehearsal.clean_up()


if __name__ == "__main__":
    sys.exit(main())
