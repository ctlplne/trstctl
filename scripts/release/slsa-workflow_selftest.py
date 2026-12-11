#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check release provenance publication and the trust settings for consumers."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent


repo = Path(__file__).resolve().parents[2]
workflow = (repo / ".github/workflows/release.yml").read_text()
helper = repo / "scripts/verify-release-artifact.sh"
jobs = dict(re.findall(r"(?ms)^  ([a-z][a-z0-9-]+):\n(.*?)(?=^  [a-z][a-z0-9-]+:\n|\Z)", workflow))
generator = re.compile(
    r"(?m)^    uses: (slsa-framework/slsa-github-generator/\.github/workflows/"
    r"generator_generic_slsa3\.yml@[0-9a-f]{40})(?:[ \t]+#.*)?$"
)
found = 0
builders = set()
for name, body in jobs.items():
    if "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@" not in body:
        continue
    found += 1
    pinned = generator.search(body)
    assert pinned, name
    builders.add("https://github.com/" + pinned.group(1))
    assert re.search(r"(?m)^      compile-generator: true$", body), name
    assert re.search(r"(?m)^      base64-subjects:", body), name
    assert re.search(r"(?m)^      upload-assets: true$", body), name
    assert re.search(r"""(?m)^      draft-release: (["'])true\1$""", body), (
        f"{name} must send provenance to the draft release"
    )

assert found == 13, found
assert 'tags: ["v*"]' in workflow
platforms = {"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"}
for platform in platforms:
    assert f"platform: {platform}" in jobs["standalone-build"], platform
    assert f"platform: {platform}" in jobs["standalone-install"], platform
assert "bash scripts/install-standalone.sh" in jobs["standalone-install"]
assert "trstctl-standalone.intoto.jsonl" in jobs["standalone-install"]
assert "standalone-install" in jobs["publish-release"]
assert "standalone-provenance" in jobs["publish-release"]
assert "trstctl-standalone.intoto.jsonl" in jobs["standalone-provenance"]
assert "trstctl-standalone.intoto.jsonl" in jobs["publish-release"]
assert "check-standalone-downloads.sh" in jobs["publish-release"]

# Feed the publication check the same filenames as a tagged release. Dropping
# any platform's archive, SBOM or checksums must block publication.
check_downloads = repo / "scripts/release/check-standalone-downloads.sh"
expected = sorted(f"trstctl_1.2.3_{platform}{suffix}" for platform in platforms
                  for suffix in (".tar.gz", ".cdx.json", "_SHA256SUMS"))
expected.extend(["slsa-verifier-v0.1.2-darwin-amd64", "slsa-verifier-v0.1.2-LICENSE.txt"])
for omitted in [None, *expected]:
    assets = [name for name in expected if name != omitted]
    assets.append("trstctl-standalone.intoto.jsonl")
    proc = subprocess.run([check_downloads, "v1.2.3"], input="\n".join(assets),
                          text=True, capture_output=True)
    if omitted is None:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode != 0 and omitted in proc.stderr, omitted

# Exercise the final shell step against a local release. Each link in the
# published notes must address an exact file checked above, including the tag.
publish = jobs["publish-release"].split("      - name: Publish the release\n", 1)[1]
command = dedent(publish.split("        run: |\n", 1)[1])
with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    gh = work / "gh"
    gh.write_text("""#!/usr/bin/env python3
from pathlib import Path
import os, sys
args = sys.argv[1:]
if "-X" in args:
    assert args[args.index("-X")+1] == "PATCH" and "draft=false" in args
    Path(os.environ["NOTES"]).write_text(next(a[5:] for a in args if a.startswith("body=")))
elif args[-1] == '.body // ""':
    print("Existing draft notes")
elif args[-1] == ".draft":
    print("false")
elif args[-1] == ".html_url":
    print("release")
else:
    raise SystemExit(1)
""")
    gh.chmod(0o755)
    env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"], NOTES=str(work/"notes"),
               GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="ctlplne/trstctl",
               GITHUB_REF_NAME="v1.2.3", RELEASE_ID="42", GITHUB_STEP_SUMMARY=str(work/"summary"),
               WINDOWS_DISTRIBUTION="Windows distribution", TERRAFORM_DISTRIBUTION="Terraform distribution",
               PYTHON_DISTRIBUTION="Python distribution")
    subprocess.run(["bash", "-c", command], env=env, check=True)
    notes = (work/"notes").read_text()
    base = "https://github.com/ctlplne/trstctl/releases/download/v1.2.3/"
    for name in expected:
        if name.endswith(".tar.gz"):
            assert f"]({base}{name})" in notes, name
    assert f"]({base}trstctl-standalone.intoto.jsonl)" in notes
    for text in ("Existing draft notes", "Windows distribution", "Terraform distribution", "Python distribution"):
        assert text in notes, text

assert len(builders) == 1, "release jobs must agree on the generator that consumers trust"
builder, = builders

# Capture the arguments and trust policy passed to the upstream verifier. This
# checks the normal operator entry point without needing a tag or GitHub OIDC.
with tempfile.TemporaryDirectory() as tmp:
    verifier = Path(tmp) / "slsa-verifier"
    verifier.write_text("""#!/usr/bin/env python3
import json, sys
from pathlib import Path
args = sys.argv[1:]
policy = Path(args[args.index("--builders") + 1]).read_text()
print(json.dumps([args, policy]))
""")
    verifier.chmod(0o755)
    env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"])
    inputs = ["v1.2.3", "cli.intoto.jsonl", "archive with spaces"]
    args, policy = json.loads(subprocess.check_output([helper, *inputs], env=env))
    assert args[0] == "build" and args[args.index("--level") + 1] == "3"
    assert "--require-signatures" in args
    signer = f"sigstore::https://token.actions.githubusercontent.com::{builder}"
    assert args[args.index("--signer") + 1] == signer
    assert args[args.index("--") + 1:] == inputs[1:]
    params = [args[i + 1] for i, arg in enumerate(args) if arg == "--param"]
    assert set(params) == {"expected_tag:v1.2.3", "expected_source:github.com/ctlplne/trstctl",
                           f"trusted_builders:[{builder}]"}
    assert f"- id: {builder.split('@')[0]}\n" in policy
    assert f"signer: '{signer}'\n" in policy
    assert "sourceRepositoryBound: true\n" in policy
    verifier.write_text("#!/bin/sh\nexit 42\n")
    assert subprocess.run([helper, *inputs], env=env).returncode == 42

print("SLSA workflow selftest: ok")
