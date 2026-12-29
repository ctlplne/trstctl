#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run the installation guide's Bash blocks with fixture files and no live clients."""
from pathlib import Path
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile

root = Path(__file__).resolve().parents[2]
doc = (root / "docs/install.md").read_text()
guide = {
    "trstctl": "#### Manual verification and extraction",
    "trstctl-cli": "## Install the exact API client",
    "trstctl-agent": "## Download a Linux or macOS host agent",
}
commit = "a" * 40
version = "0.7.999"


def trial(product, platform, problem="", *, tag_input=False):
    script = doc.split(guide[product] + "\n", 1)[1].split("```bash\n", 1)[1].split("\n```", 1)[0]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        assets, commands, caller = work/"assets", work/"tools", work/"clean"
        for folder in (assets, commands, caller):
            folder.mkdir()
        for tool in ("awk", "bash", "cat", "cp", "grep", "gzip", "jq", "mkdir", "mktemp",
                     "rm", "rmdir", "tar", "shasum" if platform.startswith("darwin") else "sha256sum"):
            (commands/tool).symlink_to(shutil.which(tool))

        def tool(name, body):
            exe = commands/name
            exe.write_text("#!/bin/bash\nset -euo pipefail\n" + body)
            exe.chmod(0o700)

        tool("uname", 'if [[ "$1" == -s ]]; then echo "$OS"; else echo "$ARCH"; fi\n')
        tool("curl", r'''
out=""
for arg in "$@"; do
    if [[ "$out" == NEXT ]]; then out="$arg"; fi
    case "$arg" in -o|--output) out=NEXT;; esac
done
case "$arg" in
    https://api.github.com/repos/ctlplne/trstctl/releases/latest) echo '{"tag_name":"v0.7.999"}'; exit ;;
    https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh) ;;
    https://github.com/ctlplne/trstctl/releases/download/v0.7.999/*) ;;
    *) exit 22 ;;
esac
cp "$HOME/assets/${arg##*/}" "${out:-${arg##*/}}"
''')
        tool("slsa-verifier", r'''
[[ "$*" == *"--level 3 --require-signatures"* && "$*" == *"expected_tag:v0.7.999"* ]]
[[ "$*" == *"-- $PROVENANCE "* && " $* " == *" $ARCHIVE "* ]]
[[ " $* " == *" $MANIFEST "* && " $* " == *" $SUMS "* ]]
echo provenance >> "$HOME/events"
[[ "$PROBLEM" != provenance ]]
''')
        tool("sudo", r'''
[[ "$*" == "install -m 0755 $PRODUCT /usr/local/bin/$PRODUCT" ]]
echo install >> "$HOME/events"
''')
        if problem=="prior":
            tool(product, 'echo previous >> "$HOME/events"\necho "previous build"\n')
        prefix = f"{product}_{version}"
        stem = f"{prefix}_{platform}"
        archive = stem+".tar.gz"
        provenance = {"trstctl":"trstctl-standalone", "trstctl-cli":"trstctl-cli",
                      "trstctl-agent":"trstctl-agent-unix"}[product]+".intoto.jsonl"
        manifest = stem+".cdx.json" if product=="trstctl" else prefix+"_manifest.json"
        sums = (stem if product=="trstctl" else prefix)+"_SHA256SUMS"
        actual = ("b"*40 if problem=="commit" else commit)
        label = "0.7.998" if problem=="version" else version
        target = "wrong/platform" if problem=="platform" else platform.replace("_","/")
        content = ('#!/bin/sh\n[ "$1" = --version ] || exit 2\necho extracted >> "$HOME/events"\n'
                   f'echo "{product} v{label} (commit {actual}, built fixture, {target}, go)"\n').encode()
        with tarfile.open(assets/archive, "w:gz") as package:
            member = tarfile.TarInfo(product)
            member.size, member.mode = len(content), 0o755
            package.addfile(member, io.BytesIO(content))
        (assets/manifest).write_text(json.dumps(dict(product=product, version="v"+version, source_commit=commit, artifacts=[archive])))
        (assets/provenance).write_text("fixture")
        (assets/sums).write_text("".join(
            hashlib.sha256((assets/f).read_bytes()).hexdigest()+"  "+f+"\n"
            for f in (archive,manifest) if problem!="missing" or f!=manifest))
        if problem=="duplicate":
            with (assets/sums).open("a") as file:
                print((assets/sums).read_text().splitlines()[0], file=file)
        if problem=="checksum":
            (assets/manifest).write_bytes((assets/manifest).read_bytes()+b" ")
        shutil.copyfile(root/"scripts/verify-release-artifact.sh", assets/"verify-release-artifact.sh")
        if problem=="policy":
            with (assets/"verify-release-artifact.sh").open("a") as file:
                file.write("\n# unexpected policy change\n")
        system, arch = platform.split("_")
        env = dict(HOME=tmp, TMPDIR=tmp, PATH=str(commands), PRODUCT=product, PROBLEM=problem,
                   OS={"darwin":"Darwin","linux":"Linux"}[system],
                   ARCH="x86_64" if arch=="amd64" else ("aarch64" if system=="linux" else "arm64"), ARCHIVE=archive, MANIFEST=manifest,
                   SUMS=sums, PROVENANCE=provenance, TRSTCTL_RELEASE_VERSION=("v" if tag_input else "")+version)
        if product=="trstctl" and tag_input:
            alias=work/f"trstctl_{platform}.tar.gz"
            shutil.copyfile(assets/archive, alias)
            env["TRSTCTL_DOWNLOADED_ARCHIVE"]=str(alias)
        run = subprocess.run(["/bin/bash","-c",script],cwd=caller,env=env,capture_output=True,timeout=10)
        events = (work/"events").read_text().splitlines() if (work/"events").exists() else []
        ok = problem in ("","prior")
        assert ok==(run.returncode==0), (product,platform,problem,run.returncode,run.stderr[:120])
        if ok:
            assert events == ["provenance","extracted"]+([] if product=="trstctl" else ["install"]), events
        else:
            assert "install" not in events and "previous" not in events, events
            if problem=="policy":
                assert not events
            if problem in ("provenance","checksum","missing","duplicate"):
                assert events==["provenance"],events
            if problem in ("version","commit","platform"):
                assert events==["provenance","extracted"],events


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run this self-test with Python assertions enabled")
    intel = subprocess.check_output(
        ["bash", root / "scripts/install-standalone.sh", "--verifier-sha256", "darwin_amd64"],
        text=True, timeout=5,
    ).strip()
    instructions = (root / "docs/supply-chain.md").read_text().split("### Verify release SLSA provenance\n",1)[1].split("\n#",1)[0]
    assert "slsa-verifier-v0.1.2-darwin-amd64" in instructions and f"`{intel}`" in instructions
    for product in guide:
        for platform in ("linux_amd64","linux_arm64","darwin_amd64","darwin_arm64"):
            trial(product, platform, tag_input=platform.endswith("arm64"))
        for issue in ("checksum","provenance","policy","missing","duplicate"):
            trial(product,"linux_amd64",issue)
        if product != "trstctl":
            for issue in ("prior", "version","commit","platform"):
                trial(product,"linux_amd64",issue)
    print("Manual install instructions verified on synthetic archives and installer commands.")
