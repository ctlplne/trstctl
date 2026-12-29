#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Exercise the installer offline with a download fixture and a test verifier."""

import hashlib
import io
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile


scripts = Path(__file__).resolve().parents[1]
programs = ("trstctl", "trstctl-signer", "trstctl-agent", "trstctl-cli")
system = platform.system().lower()
arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine().lower()]
target = f"{system}_{arch}"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def release(files, tag, legal=("LICENSE", "NOTICE", "SOURCE.txt", "THIRD_PARTY_NOTICES.txt")):
    name = f"trstctl_{tag[1:]}_{target}"
    archive = files / f"{name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for program in programs:
            data = f"#!/bin/sh\necho '{program} {tag} (commit fixture, built fixture, {system}/{arch}, fixture)'\n".encode()
            if program == "trstctl":
                data = data.replace(b"#!/bin/sh\n", b"""#!/bin/sh
if [ "$#" -eq 0 ]; then
  [ "$TRSTCTL_SERVER_ADDR" = 127.0.0.1:8443 ] && [ "$TRSTCTL_AGENT_CHANNEL_ADDR" = 127.0.0.1:9443 ] || exit 1
  pwd -P >> "$ASSETS/server-starts"
  echo "$TRSTCTL_BUNDLED_PG_CACHE_ROOT" >> "$ASSETS/cache-roots"
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = --check-config ]; then
  pwd -P
  printf '%s\\n' "$TRSTCTL_SERVER_ADDR" "$TRSTCTL_AGENT_CHANNEL_ADDR" "$TRSTCTL_BUNDLED_PG_CACHE_ROOT" "$TRSTCTL_CONFIG_FILE"
  exit "${OFFLINE_CODE:-0}"
fi
if [ "$1" = standalone ]; then
  if [ "$2" = --help ]; then
    case "${RECOVERY_HELP:-current}" in
      legacy) echo "unexpected command or argument" >&2; exit 1 ;;
      unrelated) echo "Usage: trstctl"; exit 0 ;;
    esac
    echo "Usage: trstctl standalone <backup|verify|preflight|restore> --archive FILE --key-file FILE [--home DIRECTORY]"
    exit 0
  fi
  printf '%s\\n' "$@" > "$ASSETS/recovery-args"
  pwd -P
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = setup-link ]; then
  pwd -P >> "$ASSETS/link-lookups"
  echo 'private-test-code'
  exit 0
fi
""")
            info = tarfile.TarInfo(program)
            info.mode, info.size = 0o755, len(data)
            tar.addfile(info, io.BytesIO(data))
        for notice in legal:
            info = tarfile.TarInfo("licenses/" + notice)
            info.mode, info.size = 0o644, len(notice)
            tar.addfile(info, io.BytesIO(notice.encode()))
    sbom = files / f"{name}.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}\n')
    (files / f"{name}_SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in (archive, sbom)))
    return archive, sbom


with tempfile.TemporaryDirectory() as directory:
    base = Path(directory).resolve()
    files, tools, root = base / "assets", base / "commands", base / "install"
    files.mkdir()
    tools.mkdir()
    env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", TRSTCTL_INSTALL_DIR=str(root), ASSETS=str(files))
    installer = base / "install.sh"
    trusted = scripts / "install-standalone.sh"
    pinned = subprocess.check_output(["bash", trusted, "--verifier-sha256", target], text=True).strip()
    # Only this temporary copy trusts the fixture verifier. Run the real, pinned
    # policy helper to check its executable, tag and artifact arguments.
    verifier = files / f"slsa-verifier-v0.1.2-{system}-{arch}"
    verifier.write_text("""#!/usr/bin/env bash
set -eu
[[ "$1" == build && "$2" == --level && "$3" == 3 && "$4" == --require-signatures ]]
while [[ "$1" != -- ]]; do
  if [[ "$1" == --param && "$2" == expected_tag:* ]]; then tag="${2#expected_tag:}"; fi
  shift
done
shift
if [[ "$1" == trstctl-container-and-manifest.intoto.jsonl ]]; then
  [[ $# == 2 && "$2" == trstctl-compose.yaml && "$(cat "$1")" == "fixture $tag" && "$(cat "$2")" == "fixture manifest" ]]
  exit
fi
[[ $# == 4 && "$1" == trstctl-standalone.intoto.jsonl ]]
[[ "$2" == trstctl_"${tag#v}"_*.tar.gz && "$3" == "${2%.tar.gz}.cdx.json" && "$4" == "${2%.tar.gz}_SHA256SUMS" ]]
[[ "$(cat "$1")" == "fixture $tag" ]]
""")
    assert trusted.read_text().count(pinned) == 1
    installer.write_text(trusted.read_text().replace(pinned, sha(verifier)))
    shutil.copyfile(scripts / "verify-release-artifact.sh", files / "verify-release-artifact.sh")
    curl = tools / "curl"
    curl.write_text("""#!/usr/bin/env bash
set -eu
while [[ "$1" != --output ]]; do shift; done
output="$2"
url="${!#}"
printf '%s\\n' "$url" >> "$ASSETS/requests"
if [[ -n "${DENY_URL:-}" && "$url" == "$DENY_URL" ]]; then
  echo 'curl: (22) 403' >&2
  exit 22
fi
case "$url" in
  https://github.com/ctlplne/trstctl/releases/latest) printf 'https://github.com/ctlplne/trstctl/releases/tag/v0.7.3' ;;
  https://github.com/ctlplne/trstctl/releases/download/v0.7.*/*|https://github.com/slsa-framework/verifier/releases/download/v0.1.2/slsa-verifier-*|https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh)
    cp "$ASSETS/${url##*/}" "$output" ;;
  *) exit 1 ;;
esac
""")
    curl.chmod(0o700)

    def install(*args, ok=True):
        run = subprocess.run(["bash", installer, *args], env=env, capture_output=True, text=True)
        assert (run.returncode == 0) == ok, (args, run.stderr)
        if ok:
            assert "getcwd" not in run.stderr and "shell-init" not in run.stderr, run.stderr
        return run.stdout

    tag = "v0.7.2"
    # The public commands use bash -c. The first -- is the script's name.
    requests = files / "requests"
    docker = tools / "docker"
    docker.write_text("#!/bin/sh\ntouch \"$ASSETS/docker-called\"\nexit 1\n")
    docker.chmod(0o700)
    for flag in ("--help", "-h"):
        result = subprocess.run(["bash", "-c", installer.read_text(), "--", flag],
                                env=env, capture_output=True, text=True, check=True)
        assert not result.stderr
        for hint in ("--start", "--compose", "vX.Y.Z", "latest", "without starting"):
            assert hint in result.stdout, (hint, result.stdout)
    for args in (("--start", "--compose"), ("--compose", "--start"),
                 ("--compose", "--compose"), ("--start", tag, "--start"),
                 (tag, tag), (tag, "v0.7.3"), ("--compose", "0.7"), ("--unknown",),
                 ("",), ("--start", "../v0.7.2"), (tag, "--help")):
        result = subprocess.run(["bash", installer, *args], env=env, capture_output=True, text=True)
        assert result.returncode != 0 and "--help" in result.stderr, args
    assert not root.exists() and not requests.exists() and not (files / "docker-called").exists()
    project = "https://github.com/ctlplne/trstctl/releases"
    for args, url in [((), f"{project}/latest"),
                      ((tag,), f"{project}/download/{tag}/trstctl_{tag[1:]}_{target}.tar.gz")]:
        result = subprocess.run(["bash", installer, *args], env=dict(env, DENY_URL=url),
                                capture_output=True, text=True)
        assert result.returncode != 0 and "403" in result.stderr and url in result.stderr
        assert requests.read_text().splitlines() == [url] and not (root / "bin").exists()
        requests.unlink()
    release(files, tag)
    provenance = files / "trstctl-standalone.intoto.jsonl"
    provenance.write_text(f"fixture {tag}\n")
    env.pop("TRSTCTL_SERVER_ADDR", None)
    env.pop("TRSTCTL_AGENT_CHANNEL_ADDR", None)
    env.pop("TRSTCTL_BUNDLED_PG_CACHE_ROOT", None)
    if system == "darwin":
        env.pop("TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX", None)
        install("--start", tag, ok=False)
        assert not (files / "server-starts").exists()
        env["TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX"] = "true"
    install(tag)
    assert not (files / "server-starts").exists()
    first = install("--start", tag)
    install("--start", tag)
    launcher = root / "bin" / "trstctl-eval"
    evaluation = root / "evaluation"
    assert (files / "cache-roots").read_text().splitlines() == [str(evaluation)] * 2
    assert str(launcher) + " setup-link" in first and "private-test-code" not in first
    assert "restart" in first.lower() and launcher.is_file() and not launcher.is_symlink()
    assert launcher.stat().st_mode & 0o777 == 0o700
    assert (files / "server-starts").read_text().splitlines() == [str(root / "evaluation")] * 2
    assert not list(root.glob(".install.*"))
    original = (root / "bin").resolve()
    install(tag)
    assert (root / "bin").resolve() == original and list((root / "versions").iterdir()) == [original]

    new = "v0.7.3"
    release(files, new, legal=("LICENSE",))  # A license list with a part missing.
    provenance.write_text(f"fixture {new}\n")
    install(new, ok=False)
    release(files, new, legal=("LICENSE", "NOTICE", "SOURCE.txt", "THIRD_PARTY_NOTICES.txt", "extra"))
    install(new, ok=False)
    provenance.write_text(f"fixture {tag}\n")
    archive, sbom = release(files, new)
    install("--start", new, ok=False)  # Previous tag's provenance.
    assert len((files / "server-starts").read_text().splitlines()) == 2
    install(new, ok=False)  # Install-only mode enforces the same check.
    provenance.write_text(f"fixture {new}\n")
    sbom.write_text("altered inventory\n")
    install(new, ok=False)
    archive.unlink()
    install(new, ok=False)
    release(files, new)
    original_verifier = verifier.read_bytes()
    verifier.write_bytes(original_verifier + b"# changed")
    install(new, ok=False)
    verifier.write_bytes(original_verifier)
    assert (root / "bin").resolve() == original and list((root / "versions").iterdir()) == [original]
    install()
    assert (root / "bin").resolve() != original
    for program in programs:
        output = subprocess.check_output([root / "bin" / program, "--version"], text=True)
        assert output.startswith(f"{program} {new} ")
    assert not list(root.glob(".install.*"))
    install(new, "--start")
    assert (files / "server-starts").read_text().splitlines() == [str(root / "evaluation")] * 3
    # The local command works without the installer, curl, or a previous TMPDIR.
    downloads = requests.read_bytes()
    scratch = base / "fresh temp"
    scratch.mkdir()
    local = dict(env, TMPDIR=str(scratch), TRSTCTL_INSTALL_DIR=str(base / "wrong"))
    def resume(*args, variables=local, ok=True):
        run = subprocess.run([launcher, *args], cwd=scratch, env=variables,
                             capture_output=True, text=True, stdin=subprocess.DEVNULL)
        assert (run.returncode == 0) == ok, (args, run.stderr)
        return run.stdout
    if system == "darwin":
        denied = local.copy()
        del denied["TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX"]
        resume(variables=denied, ok=False)
    resume("--start", ok=False)
    assert "preflight" in resume("--help")
    assert "check-config" in resume("--help")
    resume("check-config", "extra", ok=False)
    # An installer can be pinned independently of the requested binary release.
    # Check the actual program before promising recovery or forwarding paths.
    for mode in ("legacy", "unrelated"):
        old = dict(local, RECOVERY_HELP=mode)
        help_text = resume("--help", variables=old)
        assert "setup-link" in help_text and "newer verified" in help_text
        assert "preflight" not in help_text and "KEY_FILE" not in help_text
        for action in ("backup", "verify", "preflight", "restore"):
            denied = subprocess.run([launcher, action, "archive one", "key file"], cwd=scratch,
                                    env=old, capture_output=True, text=True)
            assert denied.returncode != 0 and "newer verified" in denied.stderr
            assert "archive one" not in denied.stderr and "key file" not in denied.stderr
        assert not (files / "recovery-args").exists()
        assert not (files / "link-lookups").exists()
        assert len((files / "server-starts").read_text().splitlines()) == 3
    resume("restore", "file", "key", ok=False)
    resume("backup", "file", ok=False)
    resume("backup", "file", "key", "--home=elsewhere", ok=False)
    for verb in ("backup", "verify", "preflight"):
        assert resume(verb, "archive one", "key file").strip() == str(scratch.resolve())
        scope = ["--home=" + str(evaluation)] if verb == "backup" else []
        assert (files / "recovery-args").read_text().splitlines() == [
            "standalone", verb, *scope, "--archive=archive one", "--key-file=key file"]
    evaluation.rename(root / "saved-offline")
    assert resume("restore", "file", "key").strip() == str(scratch.resolve())
    assert (files / "recovery-args").read_text().splitlines() == [
        "standalone", "restore", "--home=" + str(evaluation), "--archive=file", "--key-file=key"]
    assert not evaluation.exists()
    resume("check-config", ok=False)
    assert not evaluation.exists()
    (root / "saved-offline").rename(evaluation)
    starts = (files / "server-starts").read_bytes()
    settings = dict(local, TRSTCTL_CONFIG_FILE="config file.json")
    assert resume("check-config", variables=settings).splitlines() == [
        str(evaluation), "127.0.0.1:8443", "127.0.0.1:9443", str(evaluation), "config file.json"]
    overrides = dict(settings, TRSTCTL_SERVER_ADDR="127.0.0.1:18443",
                     TRSTCTL_AGENT_CHANNEL_ADDR="127.0.0.1:19443",
                     TRSTCTL_BUNDLED_PG_CACHE_ROOT=str(scratch))
    assert resume("check-config", variables=overrides).splitlines() == [
        str(evaluation), "127.0.0.1:18443", "127.0.0.1:19443", str(scratch), "config file.json"]
    resume("check-config", variables=dict(settings, OFFLINE_CODE="9"), ok=False)
    assert (files / "server-starts").read_bytes() == starts
    resume("setup-link", "extra", ok=False)
    assert not (files / "link-lookups").exists()
    assert resume("setup-link") == "private-test-code\n"
    assert (files / "link-lookups").read_text().splitlines() == [str(evaluation)]
    assert "private-test-code" not in resume()
    private_cache = base / "operator cache"
    private_cache.mkdir(0o700)
    resume(variables=dict(local, TRSTCTL_BUNDLED_PG_CACHE_ROOT=str(private_cache)))
    assert (files / "cache-roots").read_text().splitlines() == [str(evaluation)] * 4 + [str(private_cache)]
    assert requests.read_bytes() == downloads
    assert not (base / "wrong").exists()
    # Refuse a stale launcher and a redirected or shared evaluation directory.
    stale = subprocess.run([original / "trstctl-eval"], env=local, capture_output=True)
    assert stale.returncode != 0
    evaluation.rename(root / "saved")
    evaluation.symlink_to(scratch, target_is_directory=True)
    resume(ok=False)
    resume("setup-link", ok=False)
    resume("check-config", ok=False)
    evaluation.unlink()
    (root / "saved").rename(evaluation)
    evaluation.chmod(0o777)
    resume(ok=False)
    evaluation.chmod(0o700)
    assert (files / "server-starts").read_text().splitlines() == [str(evaluation)] * 5
    assert (files / "link-lookups").read_text().splitlines() == [str(evaluation)]
    env["TRSTCTL_RELEASE_DIR"] = str(files)
    install(new)
    provenance.write_text("fixture wrong-tag\n")
    install(new, ok=False)

    docker.write_text("""#!/usr/bin/env bash
set -eu
case "$*" in
  'info') [[ ! -f "$ASSETS/engine-off" ]] ;;
  'compose version') [[ ! -f "$ASSETS/no-plugin" ]] ;;
  'compose up --help') [[ ! -f "$ASSETS/no-plugin" ]] && echo '  --wait-timeout int' ;;
  'compose --env-file .env -f compose.yaml up --no-build --detach --wait --wait-timeout 300')
    [[ "$(cat compose.yaml)" == "fixture manifest" && -s .env && -z "${TRSTCTL_EVAL_DB_PASSWORD:-}" ]]
    [[ ! -f "$ASSETS/interrupt" ]] || exit 1
    echo started >> "$ASSETS/starts" ;;
  *) exit 1 ;;
esac
""")
    docker.chmod(0o700)
    # A fresh Docker configuration can find the engine while the Compose
    # command is only available as a separate executable on PATH.
    standalone = tools / "docker-compose"
    standalone.write_text("""#!/usr/bin/env bash
set -eu
echo called >> "$ASSETS/standalone-calls"
case "$*" in
  'version') exit 0 ;;
  'up --help')
    if [[ -f "$ASSETS/old-compose" ]]; then echo '--detach'; else echo '--wait-timeout int'; fi ;;
  '--env-file .env -f compose.yaml up --no-build --detach --wait --wait-timeout 300')
    [[ "$(cat compose.yaml)" == "fixture manifest" && -s .env && -z "${TRSTCTL_EVAL_DB_PASSWORD:-}" ]]
    echo started >> "$ASSETS/standalone-starts" ;;
  *) exit 1 ;;
esac
""")
    standalone.chmod(0o700)
    stack = root / "compose"
    manifest = files / "trstctl-compose.yaml"
    proof = files / "trstctl-container-and-manifest.intoto.jsonl"
    manifest.write_text("fixture manifest\n")
    proof.write_text("fixture wrong-tag\n")
    install("--compose", new, ok=False)
    assert not stack.exists()
    proof.write_text(f"fixture {new}\n")
    env["TRSTCTL_EVAL_DB_PASSWORD"] = "test-environment-override"
    first_start = install("--compose", new)
    assert "Create your first administrator" in first_start
    assert "https://localhost:8443" in first_start and "trstctl setup-link" in first_start
    previous_settings = (stack / ".env").read_bytes()
    assert (stack / ".env").stat().st_mode & 0o077 == 0
    reopened = install("--compose", new)
    assert "Create your first administrator" not in reopened
    assert "https://localhost:8443" in reopened
    assert reopened.index("sign in with your existing account") < reopened.index("Only if setup is unfinished")
    assert "trstctl setup-link" in reopened
    for message in (first_start, reopened):
        assert "TRSTCTL_EVAL_DB_PASSWORD=" not in message
        assert "trstctl-eval-" not in message
    assert (stack / ".env").read_bytes() == previous_settings
    manifest.write_text("changed after signing\n")
    install("--compose", new, ok=False)
    assert (stack / "compose.yaml").read_text() == "fixture manifest\n"
    manifest.write_text("fixture manifest\n")
    (stack / ".env").chmod(0o644)
    install("--compose", new, ok=False)
    assert (files / "starts").read_text().splitlines() == ["started", "started"]

    # A stopped first pull leaves private settings but no administrator.
    interrupted = base / "interrupted"
    env["TRSTCTL_INSTALL_DIR"] = str(interrupted)
    (files / "interrupt").touch()
    install("--compose", new, ok=False)
    settings = interrupted / "compose" / ".env"
    saved_settings = settings.read_bytes()
    assert saved_settings and settings.stat().st_mode & 0o077 == 0
    (files / "interrupt").unlink()
    resumed = install("--compose", new)
    assert "Only if setup is unfinished" in resumed and "trstctl setup-link" in resumed
    assert "TRSTCTL_EVAL_DB_PASSWORD=" not in resumed and "trstctl-eval-" not in resumed
    assert settings.read_bytes() == saved_settings
    assert (files / "starts").read_text().splitlines() == ["started"] * 3
    install(new, "--compose")
    assert settings.read_bytes() == saved_settings
    assert (files / "starts").read_text().splitlines() == ["started"] * 4
    assert not (files / "standalone-calls").exists()
    assert "docker compose exec -T" in resumed

    (files / "no-plugin").touch()
    direct = install("--compose", new)
    assert "docker-compose exec -T trstctl /usr/local/bin/trstctl setup-link" in direct
    assert "Only if setup is unfinished" in direct
    assert settings.read_bytes() == saved_settings
    assert (files / "standalone-starts").read_text().splitlines() == ["started"]
    assert (files / "starts").read_text().splitlines() == ["started"] * 4

    for blocker, hint in (("old-compose", "--wait-timeout"), ("engine-off", "Docker Engine")):
        (files / blocker).touch()
        result = subprocess.run(["bash", installer, new, "--compose"], env=env, capture_output=True, text=True)
        assert result.returncode != 0 and hint in result.stderr, (blocker, result.stderr)
        assert (files / "standalone-starts").read_text().splitlines() == ["started"]
        assert settings.read_bytes() == saved_settings
        (files / blocker).unlink()

    # Docker can lose the public registry connection before the first image
    # arrives. Retry the exact signed stack without creating new settings.
    (files / "no-plugin").unlink()
    docker.write_text("""#!/usr/bin/env bash
set -eu
case "$*" in
  info|'compose version') exit 0 ;;
  'compose up --help') echo '  --wait-timeout int' ;;
  'compose --env-file .env -f compose.yaml up --no-build --detach --wait --wait-timeout 300')
    cmp .env "$ASSETS/saved-settings"
    cmp compose.yaml "$ASSETS/trstctl-compose.yaml"
    echo attempt >> "$ASSETS/attempts"
    if [[ "$CASE" == recovered && $(wc -l < "$ASSETS/attempts") -eq 3 ]]; then exit 0; fi
    echo "$MESSAGE" >&2
    exit 1 ;;
  *) exit 1 ;;
esac
""")
    sleeper = tools / "sleep"
    sleeper.write_text('#!/bin/sh\necho "$1" >> "$ASSETS/delays"\n')
    sleeper.chmod(0o700)
    (files / "saved-settings").write_bytes(saved_settings)
    eof = ('Error response from daemon: Get "https://ghcr.io/v2/ctlplne/trstctl/manifests/sha256:abc": '
           'Get "https://ghcr.io/token?scope=repository%3Actlplne%2Ftrstctl%3Apull": EOF')
    for case, message, count in (
        ("recovered", eof, 3), ("persistent", eof, 3),
        ("denied", eof.replace("EOF", "denied"), 1),
        ("tls", eof.replace("EOF", "x509: certificate signed by unknown authority"), 1),
        ("other-host", eof.replace("ghcr.io", "ghcr.io.example.org"), 1),
        ("health", "container trstctl is unhealthy", 1),
        ("unrelated", "Error response from daemon: EOF", 1),
    ):
        for name in ("attempts", "delays"):
            (files / name).write_text("")
        env.update(CASE=case, MESSAGE=message)
        result = subprocess.run(["bash", installer, "--compose", new], env=env, capture_output=True, text=True)
        assert (result.returncode == 0) == (case == "recovered"), (case, result.stderr)
        assert (files / "attempts").read_text().splitlines() == ["attempt"] * count, case
        assert (files / "delays").read_text().splitlines() == ["2", "5"][:count-1], case
        assert ("trstctl setup-link" in result.stdout) == (case == "recovered")
        assert settings.read_bytes() == saved_settings and not list(interrupted.glob(".install.*"))
    # A different application can already own the evaluation agent port.
    # Keep the signed bytes, credentials and original Compose project on retry.
    env.update(CASE="collision", MESSAGE="bind 127.0.0.1:19443: address already in use")
    result = subprocess.run(["bash", installer, "--compose", new], env=env, capture_output=True, text=True)
    assert result.returncode != 0 and "--agent-port=39443" in result.stderr, result.stderr
    docker.write_text("""#!/usr/bin/env bash
set -eu
case "$*" in
  info|'compose version') exit 0 ;;
  'compose up --help') echo '  --wait-timeout int' ;;
  'compose --env-file .env -f compose.yaml -f compose.override.yaml up --no-build --detach --wait --wait-timeout 300')
    cmp .env "$ASSETS/saved-settings"
    cmp compose.yaml "$ASSETS/trstctl-compose.yaml"
    grep -Fxq '      TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS: "localhost:39443"' compose.override.yaml
    grep -Fxq '      - "127.0.0.1:39443:9443"' compose.override.yaml
    grep -Fxq '      - "127.0.0.1:8443:8443"' compose.override.yaml
    grep -Fxq '      - "127.0.0.1:19444:9444"' compose.override.yaml
    echo override >> "$ASSETS/port-starts" ;;
  *) exit 1 ;;
esac
""")
    for bad in ("", "0", "80", "8443", "19443", "19444", "65536", "01111", "192.168.1.2:11000", "10000\nother: true", "$(false)"):
        install("--compose", "--agent-port=" + bad, new, ok=False)
    install("--agent-port=39443", new, ok=False)
    install("--compose", "--agent-port=39443", "--agent-port=40443", new, ok=False)
    override = settings.parent / "compose.override.yaml"
    assert not override.exists() and not (files / "port-starts").exists()
    info = install("--compose", "--agent-port=39443", new)
    assert "localhost:39443" in info and "setup-link" in info
    assert override.is_file() and not override.is_symlink()
    original = override.read_bytes()
    assert override.stat().st_mode & 0o077 == 0
    assert "localhost:39443" in install("--compose", new)
    assert override.read_bytes() == original and settings.read_bytes() == saved_settings
    install("--compose", new, "--agent-port=40443", ok=False)
    assert override.read_bytes() == original
    override.write_bytes(original + b"\nextra: unexpected\n")
    install("--compose", new, ok=False)
    assert override.read_bytes() == original + b"\nextra: unexpected\n"
    override.unlink()
    override.symlink_to(settings)
    install("--compose", "--agent-port=39443", new, ok=False)
    assert settings.read_bytes() == saved_settings
    assert (files / "port-starts").read_text().splitlines() == ["override", "override"]

    # Run the actual documented commands on the disposable fixture. Keep
    # other applications, Compose settings and unknown files intact.
    guide = (scripts.parent / "docs/uninstall.md").read_text()
    section = guide.split("## One-line standalone installer", 1)[1].split("\n## Docker", 1)[0]
    remove, purge = [entry.split("\n```", 1)[0] for entry in section.split("```bash\n")[1:]]
    def instructions(script, answer="", ok=True):
        run = subprocess.run(["bash", "-c", script], env=dict(env, TRSTCTL_INSTALL_DIR=str(root)),
                             input=answer + "\n", capture_output=True, text=True)
        assert (run.returncode == 0) == ok, (run.stdout, run.stderr)
    data = evaluation / "data"
    for d in ["setup", "postgres/db", "signer/keys", "secrets"]:
        (data / d).mkdir(parents=True, exist_ok=True)
    sentinel = data / "secrets/kek.bin"
    sentinel.write_bytes(b"test-only")
    other = evaluation / "unrelated"
    other.write_bytes(b"keep")
    sibling = root / "compose" / "leave-alone"
    sibling.parent.mkdir(exist_ok=True)
    sibling.write_bytes(b"keep")
    cache = evaluation / "trstctl-pg-archives"
    cache.mkdir()
    instructions(purge, "delete evaluation", ok=False)
    active = (root / "bin").resolve()
    prior = set((root / "versions").iterdir()) - {active}
    relative = (root / "bin").readlink()
    (root / "bin").unlink()
    (root / "bin").symlink_to(scratch)
    instructions(remove, ok=False)
    assert (root / "bin").is_symlink() and (active / "trstctl").exists()
    (root / "bin").unlink()
    (root / "bin").symlink_to(relative)
    instructions(remove)
    assert not (root / "bin").is_symlink() and not active.exists()
    assert prior and all(v.is_dir() for v in prior) and sentinel.read_bytes() == b"test-only"
    instructions(purge, "keep my data", ok=False)
    pid = data / "postgres/db/postmaster.pid"
    pid.touch()
    instructions(purge, "delete evaluation", ok=False)
    pid.unlink()
    data.rename(evaluation / "saved")
    data.symlink_to(evaluation / "saved")
    instructions(purge, "delete evaluation", ok=False)
    data.unlink()
    (evaluation / "saved").rename(data)
    assert sentinel.read_bytes() == b"test-only"
    instructions(purge, "delete evaluation")
    assert not data.exists() and not cache.exists()
    assert other.read_bytes() == sibling.read_bytes() == b"keep"

print("Verified argument binding, repeat installs, interrupted upgrades, activation and Compose recovery")
