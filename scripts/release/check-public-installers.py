#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run the two public install commands on a disposable Linux release runner."""
from contextlib import contextmanager
import argparse
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
# Playwright 1.61.1, matching the browser driver in web/package-lock.json.
BROWSER = "mcr.microsoft.com/playwright@sha256:5b8f294aff9041b7191c34a4bab3ac270157a28774d4b0660e9743297b697e48"


def run(args, env, cwd, *, data=None, timeout=90):
    # Capture both streams. A setup link, password or browser diagnostic may be private.
    result = subprocess.run(args, cwd=cwd, env=env, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        message = f"{args[0]} failed during {cwd.name} verification (exit {result.returncode})"
        if args[:2] == ["docker", "run"]:
            # Never forward Playwright's raw diagnostics, which can include
            # setup or sign-in fields. Only report known milestones and lines.
            stage = "before first issuance"
            for marker, name in ((b"Verified first certificate ", "first issuance"),
                                 (b"Verified imported certificate ", "import"),
                                 (b"Verified report scheduling ", "schedule review")):
                if marker in result.stdout:
                    stage = "after " + name
            lines = re.findall(rb"first-admin\.journey\.ts:(\d{1,5}):\d+", result.stdout + result.stderr)
            message += f" {stage}"
            if lines:
                message += ", journey lines " + ", ".join(str(i) for i in sorted(set(map(int, lines)))[:8])
        raise RuntimeError(message)
    return result.stdout


def first_certificate(env, home, link, trust, issuer, modules, *, schedule_mode="off"):
    if schedule_mode not in ("off", "enabled"):
        raise ValueError("expected off or enabled for compliance report scheduling")
    if not re.fullmatch(rb"https://(?:localhost|127\.0\.0\.1):8443/setup#code=[^\s]+", link):
        raise ValueError("expected a fresh local setup link")
    if any(not pem.startswith(b"-----BEGIN CERTIFICATE-----") or b"PRIVATE KEY" in pem for pem in (trust, issuer)):
        raise ValueError("expected public certificates only")

    # No credentials in argv, bind mounts or Docker logs. Limit trust to this
    # installation inside the browser container, leaving the runner untouched.
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode="w") as tar:
        for name, body in (("setup", link), ("service.crt", trust), ("issuer.crt", issuer)):
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = 0o600, len(body)
            tar.addfile(entry, io.BytesIO(body))
        for name in ("first-run.config.ts", "first-admin.journey.ts", "local-install.ts"):
            tar.add(ROOT / "web/e2e" / name, arcname="e2e/" + name)
        for package in ("@playwright/test", "playwright", "playwright-core"):
            tar.add(modules / package, arcname="node_modules/" + package)

    output = run([
        "docker", "run", "--rm", "--init", "-i", "--log-driver=none", "--network=host",
        "--env", f"TRSTCTL_E2E_REPORT_SCHEDULE_MODE={schedule_mode}",
        "--user=pwuser", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
        "--tmpfs=/tmp:rw,nosuid,nodev,exec,mode=1777,size=768m",
        "--tmpfs=/home/pwuser:uid=1001,gid=1001,mode=700",
        "--tmpfs=/etc/ssl/certs:uid=1001,gid=1001,mode=700",
        "--shm-size=384m", "--entrypoint=/bin/sh", BROWSER, "-ec", """
            umask 077
            mkdir /tmp/journey
            cd /tmp/journey
            tar xf - --no-same-owner
            cp service.crt /etc/ssl/certs/ca-certificates.crt
            export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
            export TRSTCTL_E2E_SETUP_LINK_FILE="$PWD/setup" TRSTCTL_E2E_ISSUER_CA_FILE="$PWD/issuer.crt"
            exec node node_modules/playwright/cli.js test -c e2e/first-run.config.ts --browser webkit
        """,
    ], env, home, data=bundle.getvalue(), timeout=240)
    if (not re.search(rb"(?m)^\s*1 passed\b", output) or b"skipped" in output
            or b"Verified first certificate " not in output or b"Verified imported certificate " not in output):
        raise RuntimeError("missing first-certificate or import evidence from the browser")
    if re.findall(rb"(?m)^Verified report scheduling (\S+)\s*$", output) != [schedule_mode.encode()]:
        raise RuntimeError("missing or conflicting report scheduling evidence from the browser")


def startup_timeout(deadline, limit):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("standalone startup deadline exceeded")
    return min(limit, remaining)


def await_setup_file(process, evaluation, deadline):
    # HTTPS proves liveness. The first-run worker separately publishes the
    # default link by atomic rename. Leave all link reading to setup-link.
    path = evaluation / "data/setup/first-admin-link.txt"
    while process.poll() is None:
        if (path.parent / "claimed").exists():
            raise RuntimeError("fresh installation is already claimed")
        try:
            info = path.lstat()
        except FileNotFoundError:
            time.sleep(startup_timeout(deadline, 0.2))
            continue
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid():
            raise RuntimeError("expected a private first-administrator link file")
        return
    raise RuntimeError("standalone server exited before first-administrator setup")


def startup_diagnostic(output, process):
    # Runtime output may contain a setup URL or private deployment details.
    # Inspect only a bounded private tail and return fixed labels and numbers.
    fd = output.fileno()
    body = os.pread(fd, 65536, max(0, os.fstat(fd).st_size - 65536))
    stage = "no startup milestone observed"
    for marker, label in (
        (b"Downloading ", "installer download started"),
        (b"Verifying the signed build record", "release verification started"),
        (b"Installed ", "release installed"),
        (b"Starting trstctl in ", "application startup started"),
        (b"bundled PostgreSQL ready", "PostgreSQL ready"),
    ):
        if marker in body:
            stage = label
    code = process.poll()
    state = "process still running" if code is None else f"process exit {int(code)}"
    details = [state, "last milestone: " + stage]
    status = re.search(rb"download https://repo[.]maven[.]apache[.]org/maven2/[^\s]*: HTTP (404|429|500|502|503|504)\b", body)
    if status:
        details.append("PostgreSQL download HTTP " + status[1].decode("ascii"))
    for marker, label in (
        (b"trstctl install: Could not download ", "installer asset download failed"),
        (b"trstctl install: SHA-256 mismatch for ", "installer checksum failed"),
        (b"address already in use", "listener address already in use"),
        (b"acquire bundled PostgreSQL:", "PostgreSQL archive acquisition failed"),
        (b"start bundled postgres on port ", "PostgreSQL process startup failed"),
    ):
        if marker in body:
            details.append(label)
    return " (" + "; ".join(details) + ")"


@contextmanager
def standalone(command, env, home, tag, commit, *, staged=False):
    root = home / ".local/share/trstctl"
    evaluation = root / "evaluation"
    binary = root / "bin/trstctl"
    service = evaluation / "data/tls/internal-server.crt"
    # In CI the standalone files have already been extracted from this checkout's archive.
    cwd = evaluation if staged else home
    with tempfile.TemporaryFile() as startup_output, subprocess.Popen(
            command, env=env, cwd=cwd, stdout=startup_output, stderr=subprocess.STDOUT) as process:
        try:
            deadline = time.monotonic() + 300
            while process.poll() is None and time.monotonic() < deadline:
                if service.exists():
                    health = subprocess.run([
                        "curl", "-qfsS", "--ipv4", "--max-time", "2", "--cacert", service,
                        "https://localhost:8443/healthz",
                    ], env=env, cwd=home, capture_output=True, timeout=startup_timeout(deadline, 90))
                    if health.returncode == 0 and json.loads(health.stdout).get("status") == "ok":
                        break
                time.sleep(startup_timeout(deadline, 1))
            else:
                raise RuntimeError("public standalone installation did not reach trusted HTTPS"
                                   + startup_diagnostic(startup_output, process))
            version = run([binary, "--version"], env, evaluation, timeout=startup_timeout(deadline, 90))
            if not version.startswith(f"trstctl {tag} (commit {commit},".encode()):
                raise ValueError("installed binary does not identify the tagged commit")
            await_setup_file(process, evaluation, deadline)
            setup = run([binary, "setup-link"], env, evaluation, timeout=startup_timeout(deadline, 90))
            yield setup.splitlines()[0], service.read_bytes(), (evaluation / "data/ca/issuing-ca.crt").read_bytes()
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise
        if process.returncode != 0:
            raise RuntimeError("standalone server did not shut down cleanly")


@contextmanager
def compose(command, env, home, tag, commit):
    stack = home / ".local/share/trstctl/compose"
    # The installer also supports a standalone Compose CLI. In a fresh home
    # Docker Desktop may have no plugin. Use the same CLI through cleanup.
    for cli in (["docker", "compose"], ["docker-compose"]):
        try:
            if b"--wait-timeout" in run([*cli, "up", "--help"], env, home):
                break
        except (FileNotFoundError, RuntimeError):
            continue
    else:
        raise RuntimeError("Compose with --wait-timeout is required")
    client = [*cli, "--env-file", ".env", "-f", "compose.yaml"]
    try:
        run(command, env, home, timeout=600)
        control = [*client, "exec", "-T", "trstctl", "/usr/local/bin/trstctl"]
        version = run([*control, "--version"], env, stack)
        if not version.startswith(f"trstctl {tag} (commit {commit[:12]},".encode()):
            raise ValueError("running service does not identify the tagged commit")
        setup = run([*control, "setup-link"], env, stack)
        for src, dst in (("/public-trust/control-plane.crt", "service.crt"), ("/data/ca/issuing-ca.crt", "issuer.crt")):
            run([*client, "cp", "trstctl:" + src, home / dst], env, stack)
        yield setup.splitlines()[0], (home / "service.crt").read_bytes(), (home / "issuer.crt").read_bytes()
    finally:
        # Only clean the random project created inside this fresh home.
        settings = stack / ".env"
        if settings.is_file() and (stack / "compose.yaml").is_file():
            if not re.fullmatch(rb"COMPOSE_PROJECT_NAME=trstctl-eval-[a-f0-9]{16}", settings.read_bytes().splitlines()[0]):
                raise ValueError("refusing cleanup outside the isolated installer project")
            run([*client, "down", "--volumes"], env, stack, timeout=120)


def verify_guides(root, work):
    """Fail before publication if the commands a reader copies install stale code."""
    pins = set()
    prefix = ("installer=$(curl -fsSL --proto '=https' --proto-redir '=https' "
              "https://raw.githubusercontent.com/ctlplne/trstctl/")
    suffix = '/scripts/install-standalone.sh) && bash -c "$installer" -- --'
    pattern = re.compile(re.escape(prefix) + r"([0-9a-f]{40})" + re.escape(suffix) + r"(start|compose)")
    for guide in ("README.md", "docs/install.md", "docs/getting-started.md"):
        modes = []
        for line in (root / guide).read_text().splitlines():
            if not line.lstrip().startswith("installer=$("):
                continue
            match = pattern.fullmatch(line.strip())
            if not match:
                raise ValueError(f"{guide} has an unexpected public installer command")
            pins.add(match[1])
            modes.append(match[2])
        if sorted(modes) != ["compose", "start"]:
            raise ValueError(f"{guide} needs one standalone and one Compose command")
    # Another page, such as the upgrade of a Compose stack, may run the installer too.
    named = re.compile(r"raw\.githubusercontent\.com/ctlplne/trstctl/([0-9a-f]{40})/scripts/install-standalone\.sh")
    for page in sorted((root / "docs").rglob("*.md")):
        pins.update(named.findall(page.read_text()))
    if len(pins) != 1:
        raise ValueError("public installation guides disagree on the installer revision")
    pin = pins.pop()
    url = f"https://raw.githubusercontent.com/ctlplne/trstctl/{pin}/scripts/install-standalone.sh"
    public = run(["curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "20",
                  "--retry", "3", "--retry-all-errors", url], {"HOME": str(work), "PATH": os.environ["PATH"]},
                 work, timeout=110)
    if public != (root / "scripts/install-standalone.sh").read_bytes():
        raise ValueError("the documented installer differs from the release checkout")
    print(f"Both commands in all three guides pin the release installer at {pin}")


def verify(repository, tag, commit, work):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected a repository and exact commit")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", tag):
        raise ValueError("expected a release tag")
    config = work / "docker"
    config.mkdir(mode=0o700)
    (config / "config.json").write_text('{"auths":{"ghcr.io":{}}}')
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "DOCKER_CONFIG": str(config)}
    url = f"https://raw.githubusercontent.com/{repository}/{commit}/scripts/install-standalone.sh"
    installer = run(["curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "20",
                     "--retry", "3", "--retry-all-errors", url], env, work, timeout=110)
    if installer != (ROOT / "scripts/install-standalone.sh").read_bytes():
        raise ValueError("the public installer differs from the tagged checkout")

    # Only the test driver needs Node. Neither installation sees a checkout,
    # staged assets, a registry login or a GitHub token.
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(ROOT / "web" / name, work / name)
    run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], env, work, timeout=240)
    run(["docker", "pull", "--quiet", BROWSER], env, work, timeout=240)
    for option, launch in (("--start", standalone), ("--compose", compose)):
        home = work / option[2:]
        home.mkdir(mode=0o700)
        fresh = dict(env, HOME=str(home))
        command = ["bash", "-c", installer.decode().rstrip("\n"), "--", option, tag]
        print(f"Testing public {option} on {tag}", flush=True)
        with launch(command, fresh, home, tag, commit) as materials:
            first_certificate(fresh, home, *materials, work / "node_modules")
        print(f"{option} passed first issuance, independent chain verification, import and returning sign-in")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("tag")
    parser.add_argument("--check-guides", action="store_true", help="Compare the documented installer with this checkout before publication")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        if args.check_guides:
            verify_guides(ROOT, Path(directory))
        else:
            verify(args.repository, args.tag, revision, Path(directory))
