#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Prove both public installer paths must complete with the release identity and a new browser account."""
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
from unittest.mock import MagicMock, patch


script = Path(__file__).with_name("check-public-installers.py")
checks = runpy.run_path(str(script))
verify = checks["verify"]
root = script.parents[2]
source = (root / "scripts/install-standalone.sh").read_bytes()
commit = "abcdef0123" * 4
tag = "v1.2.3"
certificate = b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----"
link = b"https://localhost:8443/setup#code=synthetic-only"
passed = b"Verified first certificate {}\nVerified imported certificate {}\nVerified report scheduling off\n  1 passed (10s)\n"


def trial(work, defect, *, standalone_cli=False):
    calls, cleaned = [], []
    process = MagicMock()
    process.__enter__.return_value = process
    process.poll.return_value = None
    process.returncode = 0

    def installed(args, env, cwd):
        assert set(env) == {"PATH", "HOME", "DOCKER_CONFIG"}
        assert cwd == Path(env["HOME"]) and not list(cwd.iterdir())
        assert json.loads((Path(env["DOCKER_CONFIG"]) / "config.json").read_bytes()) == {"auths": {"ghcr.io": {}}}
        assert args == ["bash", "-c", source.decode().rstrip("\n"), "--", "--" + cwd.name, tag]
        app = cwd / ".local/share/trstctl"
        calls.append(cwd.name)
        if cwd.name == "start":
            for file in ("tls/internal-server.crt", "ca/issuing-ca.crt"):
                dst = app / "evaluation/data" / file
                dst.parent.mkdir(parents=True)
                dst.write_bytes(certificate)
            return process
        stack = app / "compose"
        stack.mkdir(parents=True)
        (stack / ".env").write_bytes(b"COMPOSE_PROJECT_NAME=trstctl-eval-123456789abcdef0\n")
        (stack / "compose.yaml").write_bytes(b"{}")

    def execute(args, *, env, cwd, **kwargs):
        assert set(env) == {"PATH", "HOME", "DOCKER_CONFIG"}
        body = b""
        if args[0] == "curl" and cwd == work:
            assert args[-1] == f"https://raw.githubusercontent.com/ctlplne/trstctl/{commit}/scripts/install-standalone.sh"
            body = source + (b"stale" if defect == "installer" else b"")
        elif args[0] == "npm":
            assert "--ignore-scripts" in args
            for package in ("playwright", "playwright-core", "@playwright/test"):
                (cwd / "node_modules" / package).mkdir(parents=True)
        elif args[0] == "bash":
            installed(args, env, cwd)
        elif args[0] == "curl":
            assert "--cacert" in args
            body = b'{"status":"ok"}'
        elif args[-2:] == ["up", "--help"]:
            if args[0] == "docker" and standalone_cli:
                return subprocess.CompletedProcess(args, 125, stdout=b"", stderr=b"unknown command")
            body = b"  --wait-timeout"
        elif args[-1] == "--version":
            revision = commit if cwd.name == "evaluation" else commit[:12]
            if defect == "revision-" + cwd.name:
                revision = "0" * len(revision)
            body = f"trstctl {tag} (commit {revision}, built today)".encode()
        elif args[-1] == "setup-link":
            body = link + b"\n"
            if defect == "link":
                body = body.replace(b"localhost", b"outside.invalid")
        elif "cp" in args:
            Path(args[-1]).write_bytes(certificate + (b"PRIVATE KEY" if defect == "key" else b""))
        elif args[:2] == ["docker", "run"]:
            assert "--user=pwuser" in args and "--log-driver=none" in args and "--read-only" in args
            assert link.decode() not in str(args) and "ignoreHTTPSErrors" not in str(args)
            assert "TRSTCTL_E2E_REPORT_SCHEDULE_MODE=off" in args
            with tarfile.open(fileobj=io.BytesIO(kwargs["input"])) as archive:
                assert archive.getmember("setup").mode == 0o600
                assert archive.extractfile("setup").read() == link
                assert archive.extractfile("e2e/first-admin.journey.ts").read() == (root / "web/e2e/first-admin.journey.ts").read_bytes()
            calls.append("browser-" + cwd.name)
            body = passed
            if defect == "skip-" + cwd.name:
                body = b"1 skipped"
            if defect == "no-issuance":
                body = passed.replace(b"Verified first certificate", b"")
            if defect == "no-import":
                body = passed.replace(b"Verified imported certificate", b"")
            if defect == "wrong-edition":
                body = passed.replace(b"scheduling off", b"scheduling enabled")
            if defect == "no-schedule":
                body = passed.replace(b"Verified report scheduling off", b"")
        elif args[-2:] == ["down", "--volumes"]:
            assert cwd == work / "compose/.local/share/trstctl/compose"
            assert args[0] == ("docker-compose" if standalone_cli else "docker")
            cleaned.append(cwd)
        else:
            assert args[:2] == ["docker", "pull"] and "@sha256:" in args[-1]
        return subprocess.CompletedProcess(args, 0, stdout=body, stderr=b"")

    with patch("subprocess.Popen", side_effect=lambda args, **kw: installed(args, kw["env"], kw["cwd"])), \
            patch("subprocess.run", side_effect=execute):
        try:
            verify("ctlplne/trstctl", tag, commit, work)
        except (ValueError, RuntimeError) as error:
            assert defect and link.decode() not in str(error), (defect, error)
        else:
            assert not defect and calls == ["start", "browser-start", "compose", "browser-compose"]
    assert process.terminate.call_count == int("start" in calls)
    assert len(cleaned) == int("compose" in calls)
    if defect == "installer":
        assert calls == []
    if defect in ("link", "revision-evaluation"):
        assert calls == ["start"]
    if defect in ("key", "revision-compose"):
        assert calls[-1] == "compose"


for defect in (None, "installer", "revision-evaluation", "revision-compose", "link", "key", "skip-start",
               "skip-compose", "no-issuance", "no-import", "no-schedule", "wrong-edition"):
    with tempfile.TemporaryDirectory() as directory:
        trial(Path(directory), defect)
with tempfile.TemporaryDirectory() as directory:
    trial(Path(directory), None, standalone_cli=True)

# A synthetic Enterprise run must prove the form was tested. A passing
# Community test, a mixed receipt and an unrecognized mode must all fail.
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    for package in ("playwright", "playwright-core", "@playwright/test"):
        (work / package).mkdir(parents=True)
    enabled = passed.replace(b"scheduling off", b"scheduling enabled")
    for mode, output, success in [
        ("enabled", enabled, True),
        ("enabled", passed, False),
        ("enabled", enabled + passed, False),
        ("unexpected", enabled, False),
    ]:
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=output)) as command:
            try:
                checks["first_certificate"]({}, work, link, certificate, certificate, work, schedule_mode=mode)
            except (ValueError, RuntimeError):
                assert not success
            else:
                assert success
            if mode == "unexpected":
                command.assert_not_called()
            else:
                command.assert_called_once()
                assert "TRSTCTL_E2E_REPORT_SCHEDULE_MODE=enabled" in command.call_args.args[0]

# Keep the browser's private stdout and stderr out of a failed step, but
# tell the operator where it stopped. Never print arbitrary browser strings.
failure = subprocess.CompletedProcess([], 1, stdout=b"Verified first certificate {}\n" + link,
                                      stderr=b"first-admin.journey.ts:117:5 " + link)
with patch("subprocess.run", return_value=failure):
    try:
        checks["run"](["docker", "run"], {}, root)
    except RuntimeError as error:
        assert link.decode() not in str(error)
        assert "after first issuance" in str(error) and "journey lines 117" in str(error)
    else:
        raise AssertionError("a browser failure passed")

# Check both commands in the three real documents. A pin mismatch must
# stop the release before anything is executed from the downloaded file.
check_guides = runpy.run_path(str(script))["verify_guides"]
with tempfile.TemporaryDirectory() as directory:
    base = Path(directory)
    (base / "scripts").mkdir()
    (base / "docs").mkdir()
    (base / "scripts/install-standalone.sh").write_bytes(source)
    for name in ("README.md", "docs/install.md", "docs/getting-started.md"):
        (base / name).write_bytes((root / name).read_bytes())
    page = base / "docs/install.md"
    original = page.read_text()
    start = next(line for line in original.splitlines() if line.endswith(' -- --start'))
    revision = start.split("trstctl/", 1)[1].split("/", 1)[0]
    for defect, content in [
        ("", original),
        ("old-launcher", original),
        ("missing", original.replace(start, "")),
        ("duplicate", original.replace(start, start.replace("--start", "--compose"))),
        ("floating", original.replace(revision, "main")),
        ("divergent", original.replace(revision, "9" * 40, 1)),
        ("different-host", original.replace("raw.githubusercontent.com", "outside.invalid")),
        ("appended", original.replace(start, start + " && true")),
    ]:
        page.write_text(content)
        response = source if defect != "old-launcher" else source + b"unexpected"
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=response)) as client:
            try:
                check_guides(base, base)
            except ValueError:
                assert defect
            else:
                assert not defect, defect
            if defect in ("", "old-launcher"):
                client.assert_called_once()
                call = client.call_args
                assert call.args[0][-1] == f"https://raw.githubusercontent.com/ctlplne/trstctl/{revision}/scripts/install-standalone.sh"
                assert set(call.kwargs["env"]) == {"PATH", "HOME"}
            else:
                client.assert_not_called()
    # A page beside the three, such as the upgrade of a Compose stack, may not run an older installer.
    page.write_text(original)
    (base / "docs/runbooks").mkdir()
    (base / "docs/runbooks/compose-upgrade.md").write_text(
        f"https://raw.githubusercontent.com/ctlplne/trstctl/{'9' * 40}/scripts/install-standalone.sh")
    with patch("subprocess.run") as client:
        try:
            check_guides(base, base)
        except ValueError:
            client.assert_not_called()
        else:
            raise AssertionError("an older installer on another page passed")

print("Public installer verification fixtures passed")
