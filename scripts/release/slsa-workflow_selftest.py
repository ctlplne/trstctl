#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check release provenance publication and the trust settings for consumers."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import warnings
import zipfile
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

assert found == 14, found

# Run the actual MSI verification step. Git Bash and MSYS2 can map an absolute
# /tmp path to different directories. Model a second runtime that only shares
# the checkout, and require both a unique payload and byte-for-byte equality.
msi_step = jobs["agent-windows"].split("      - name: Verify the checksum manifest\n", 1)[1]
msi_check = dedent(msi_step.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0])
msi_tools = r"""
unzip() { echo 'unzip is unavailable on the Windows runner' >&2; return 127; }
msiinfo() {
  printf 'ProductVersion\t%s\r\n' "$PRODUCT_VERSION"
}
msiextract() {
  [[ "$1" == -C && "$3" == dist/trstctl-agent.msi ]]
  mkdir -p "$2/Program Files/trstctl"
  if [[ "$CASE" != missing ]]; then
    cp dist/trstctl-agent.exe "$2/Program Files/trstctl/trstctl-agent.exe"
  fi
  case "$CASE" in
    changed) echo changed >> "$2/Program Files/trstctl/trstctl-agent.exe" ;;
    duplicate) cp dist/trstctl-agent.exe "$2/trstctl-agent.exe" ;;
  esac
  licenses="$2/Program Files/trstctl/licenses"
  mkdir -p "$licenses"
  cp terms/* "$licenses/"
  case "$CASE" in
    unlicensed) rm "$licenses/LICENSE" ;;
    other-license) echo other > "$licenses/LICENSE" ;;
    extra-msi) echo extra > "$licenses/extra" ;;
    duplicate-msi) mkdir -p "$2/Other/trstctl"; cp -R "$licenses" "$2/Other/trstctl/" ;;
  esac
}
cmp() {
  [[ "$2" == dist/* ]] || { echo 'payload outside the shared checkout' >&2; return 2; }
  command cmp "$@"
}
"""
for case in ("valid", "valid-ee", "changed", "missing", "duplicate", "unlicensed", "other-license",
             "wrong-version", "wrong-checksum", "wrong-zip-checksum", "extra-msi", "duplicate-msi",
             "missing-both", "empty-license", "missing-zip", "extra-zip", "duplicate-zip", "zip-link",
             "zip-traversal", "broken-zip"):
    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(tmp) / "dist"
        dist.mkdir()
        checker = Path(tmp) / "scripts/release/check-windows-licenses.py"
        checker.parent.mkdir(parents=True)
        checker.write_bytes((repo / "scripts/release/check-windows-licenses.py").read_bytes())
        terms = Path(tmp) / "terms"
        terms.mkdir()
        for name in ("LICENSE", "NOTICE", "SOURCE.txt", "THIRD_PARTY_NOTICES.txt"):
            (terms / name).write_bytes((name + "\n").encode())
        if case == "valid-ee":
            (terms / "LICENSE.ee").write_bytes(b"enterprise\n")
        if case == "missing-both":
            (terms / "NOTICE").unlink()
        if case == "empty-license":
            (terms / "LICENSE").write_bytes(b"")
        archive = dist / "trstctl-agent-windows-licenses.zip"
        subprocess.run(["python3", str(repo / "scripts/release/legal-archive.py"), terms, archive], check=True)
        if case == "missing-zip":
            (terms / "LICENSE.ee").write_bytes(b"enterprise\n")
        elif case in ("extra-zip", "duplicate-zip", "zip-traversal"):
            with zipfile.ZipFile(archive, "a") as legal, warnings.catch_warnings():
                warnings.filterwarnings("ignore", "Duplicate name: 'licenses/LICENSE'", UserWarning)
                name = {"extra-zip": "licenses/extra", "duplicate-zip": "licenses/LICENSE",
                        "zip-traversal": "licenses/../extra"}[case]
                legal.writestr(name, b"LICENSE\n")
        elif case == "zip-link":
            with zipfile.ZipFile(archive, "w") as legal:
                for path in terms.iterdir():
                    entry = zipfile.ZipInfo("licenses/" + path.name)
                    if path.name == "LICENSE":
                        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                    legal.writestr(entry, path.read_bytes())
        elif case == "broken-zip":
            archive.write_bytes(b"not a zip")
        sums = []
        for name in ("trstctl-agent.exe", "trstctl-agent.msi"):
            data = name.encode()
            (dist / name).write_bytes(data)
            sums.append(hashlib.sha256(data).hexdigest() + "  " + name)
        sums.append(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name)
        (dist / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        if case == "wrong-checksum":
            (dist / "trstctl-agent.msi").write_bytes(b"wrong")
        if case == "wrong-zip-checksum":
            with zipfile.ZipFile(archive, "a") as legal:
                legal.comment = b"changed"
        env = dict(PATH=os.environ["PATH"], CASE=case, GITHUB_REF_NAME="v1.2.3",
                   PRODUCT_VERSION="1.2.4" if case == "wrong-version" else "1.2.3")
        result = subprocess.run(["bash", "-c", msi_tools + msi_check], cwd=tmp, env=env,
                                capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == (case in ("valid", "valid-ee")), (case, result.stdout, result.stderr)
        assert sorted(p.name for p in dist.iterdir()) == [
            "SHA256SUMS", "trstctl-agent-windows-licenses.zip", "trstctl-agent.exe", "trstctl-agent.msi"]

# GitHub can acknowledge a draft before either read path sees it. Run the
# actual step with a local gh stand-in and count every attempted write.
draft_script = dedent(jobs["draft-release"].split("        run: |\n", 1)[1])
draft_cli = r"""
sleep() { :; }
gh() {
  case "$1 $2" in
    "api --paginate")
      echo read >> reads
      case "$SCENARIO" in
        existing) ;;
        published) echo '[{"tag_name":"v1.2.3","id":31,"draft":false}]'; return ;;
        duplicate) echo '[{"tag_name":"v1.2.3","id":31,"draft":true},{"tag_name":"v1.2.3","id":32,"draft":true}]'; return ;;
        unavailable) return 1 ;;
        missing) echo '[]'; return ;;
        *) if [ "$(wc -l < reads)" -lt 4 ]; then echo '[]'; return; fi ;;
      esac
      echo '[{"tag_name":"v1.2.3","id":31,"draft":true}]'
      ;;
    "release create")
      echo create >> writes
      [[ "$3" == v1.2.3 && " $* " == *" --draft "* && " $* " == *" --verify-tag "* ]]
      ;;
    "release view")
      if [[ "$SCENARIO" == delayed && ! -f viewed ]]; then touch viewed; return 1; fi
      if [[ "$SCENARIO" == wrong ]]; then echo '{"databaseId":32,"isDraft":true}'; return; fi
      echo '{"databaseId":31,"isDraft":true}'
      ;;
    *) return 1 ;;
  esac
}
"""
for scenario, creates, ready in [
    ("delayed", 1, True), ("existing", 0, True), ("missing", 1, False),
    ("duplicate", 0, False), ("published", 0, False), ("unavailable", 0, False),
    ("wrong", 1, False),
]:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        output = work / "output"
        env = dict(PATH=os.environ["PATH"], SCENARIO=scenario, GITHUB_REF_NAME="v1.2.3",
                   GITHUB_REPOSITORY="test/project", GITHUB_OUTPUT=str(output))
        result = subprocess.run(["bash", "-c", draft_cli + draft_script], cwd=work, env=env,
                                capture_output=True, text=True, timeout=10)
        writes = work / "writes"
        assert (writes.read_text().splitlines() if writes.exists() else []) == ["create"] * creates, scenario
        assert (result.returncode == 0) == ready, (scenario, result.stdout, result.stderr)
        if ready:
            assert output.read_text() == "release_id=31\n"
        else:
            assert not output.exists()

assert 'tags: ["v*"]' in workflow
platforms = {"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"}
# The --version check never starts the database. Require a pinned runtime
# and a scan for every platform the release builds and installs.
for job in ("standalone-build", "standalone-install"):
    targets = re.findall(r"(?m)^ +- platform: (\S+)$", jobs[job])
    assert sorted(targets) == sorted(platforms), (job, targets)
manifest = json.loads((repo / "deploy/supply-chain/embedded-postgres.json").read_text())
archives = {item["arch"] for item in manifest["archives"]}
ci = (repo / ".github/workflows/ci.yml").read_text()
# A green push must catch moved base tags before the release fans out. Run
# the real resolver against an offline registry stand-in. One mismatch must
# fail the check while still reporting all the other mismatches.
preflight = "bash scripts/ci/verify-release-bases.sh"
helm_job = re.search(r"(?ms)^  helm:\n(.*?)(?=^  [a-z0-9-]+:)", ci).group(1)
assert "        run: python3 -I scripts/release/render-eval-compose_selftest.py\n" in helm_job
assert "          python3 scripts/release/render-eval-compose_selftest.py\n" in jobs["compose-manifest"]
lint_job = re.search(r"(?ms)^  build-lint:\n(.*?)(?=^  [a-z0-9-]+:)", ci).group(1)
assert re.search(r"(?m)^        run: " + re.escape(preflight) + "$", lint_job)
pins = dict(re.findall(r"(?m)^([A-Z0-9_]+)=(sha256:[a-f0-9]{64})$",
                       (repo / ".github/base-image-digests.env").read_text()))
go = re.search(r"(?m)^toolchain go(\S+)$", (repo / "go.mod").read_text()).group(1)
bases = {
    "node:22-bookworm-slim": pins["NODE_22_BOOKWORM_SLIM"],
    "debian:bookworm-slim": pins["DEBIAN_BOOKWORM_SLIM"],
    "gcr.io/distroless/static-debian12:nonroot": pins["DISTROLESS_STATIC_DEBIAN12_NONROOT"],
    f"golang:{go}-bookworm": pins[f"GOLANG_{go.replace('.', '_')}_BOOKWORM"],
}
with tempfile.TemporaryDirectory() as tmp:
    docker = Path(tmp) / "docker"
    for moved in (set(), {"debian:bookworm-slim"}, set(bases)):
        calls = Path(tmp) / "lookups"
        calls.write_text("")
        cases = [f"  {name}) echo {('sha256:' + '0' * 64) if name in moved else digest} ;;"
                 for name, digest in bases.items()]
        docker.write_text('#!/bin/sh\nset -eu\ntest "$1 $2 $3" = "buildx imagetools inspect"\n'
                          'echo "$4" >> "$CALLS"\ncase "$4" in\n' +
                          "\n".join(cases) + "\n  *) exit 1 ;;\nesac\n")
        docker.chmod(0o700)
        result = subprocess.run(preflight.split(), cwd=repo, env=dict(CALLS=str(calls),
                                PATH=tmp + os.pathsep + os.environ["PATH"]), timeout=15,
                                capture_output=True, text=True)
        assert sorted(calls.read_text().splitlines()) == sorted(bases), result.stderr
        assert (result.returncode != 0) == bool(moved), (moved, result.stderr)
        assert all(f"{name} HAS MOVED" in result.stderr for name in moved)

matrix = re.search(r"(?m)^ +embedded-postgres-arch: \[([^\]]+)\]$", ci)
assert matrix, "missing PostgreSQL scan matrix"
scanned = {item.strip() for item in matrix.group(1).split(",")}
assert archives == scanned, (archives, scanned)
subprocess.run(["python3", str(repo / "scripts/release/standalone-inventory_selftest.py")], check=True)
for platform in platforms:
    assert f"platform: {platform}" in jobs["standalone-build"], platform
    assert f"platform: {platform}" in jobs["standalone-install"], platform
    system, arch = platform.split("_")
    archive = f"{system}-{'arm64v8' if arch == 'arm64' else arch}"
    assert archive in archives, f"{platform} has no pinned PostgreSQL archive for first boot"
assert 'bash scripts/install-standalone.sh --start "$GITHUB_REF_NAME"' in jobs["standalone-install"]
assert 'data/tls/internal-server.crt' in jobs["standalone-install"]
assert 'curl' in jobs["standalone-install"] and '--cacert' in jobs["standalone-install"]
assert 'setup-link' in jobs["standalone-install"]
assert "trstctl-standalone.intoto.jsonl" in jobs["standalone-install"]
assert "standalone-install" in jobs["publish-release"]

# Keep the setup link private and consume the output that follows it. With
# pipefail, a reader that quits at the first match can make the CLI fail.
link_check = jobs["standalone-install"].split('bin/trstctl" setup-link) |', 1)[1].split("; then", 1)[0].strip()
for line, valid in [
    ("https://localhost:8443/setup#code=TEST-ONLY", True),
    ("https://127.0.0.1:8443/setup#code=TEST-ONLY", True),
    ("https://localhost:8443/", False),
    ("https://localhost:8443/setup#code=", False),
    ("http://localhost:8443/setup#code=TEST-ONLY", False),
]:
    result = subprocess.run(["bash", "-c", link_check], text=True, capture_output=True,
                            input=line + "\n" + ("Expires: fixture\n" * 8192), timeout=10)
    assert not result.stdout and not result.stderr
    assert (result.returncode == 0) == valid
# Compose also prints more lines after the setup link. Require the same
# private, complete check and exercise the producer under pipefail.
compose_check = jobs["compose-install"].split("bin/trstctl setup-link |", 1)[1].splitlines()[0].strip()
for line, valid in [
    ("https://localhost:8443/setup#code=fixture", True),
    ("https://localhost:8443/setup#code=", False),
    ("https://outside.invalid/setup#code=fixture", False),
]:
    for suffix in ("", "Expires: fixture\n" * 64000):
        result = subprocess.run(["bash", "-o", "pipefail", "-c", "cat | " + compose_check],
                                text=True, capture_output=True, input=line + "\n" + suffix, timeout=10)
        assert not result.stdout and not result.stderr
        assert result.returncode == (0 if valid else 1), result.returncode
assert compose_check == link_check
assert "standalone-provenance" in jobs["publish-release"]
assert "trstctl-standalone.intoto.jsonl" in jobs["standalone-provenance"]
assert "trstctl-standalone.intoto.jsonl" in jobs["publish-release"]
assert "check-standalone-downloads.sh" in jobs["publish-release"]

# The same signed manifest must move from the builder to the draft, run on
# anonymous pulls and be present when the release is made visible.
assert "service: [postgres, nats]" in jobs["compose-data-images"]
assert "cosign sign" in jobs["compose-data-images"] and "cosign attest" in jobs["compose-data-images"]
assert "needs: [image, compose-data-images]" in jobs["compose-manifest"]
assert "name: trstctl-agent-kubernetes" in jobs["image"] and "name: trstctl-agent-kubernetes" in jobs["compose-manifest"]
subjects_step = jobs["compose-manifest"].split("        id: subjects\n", 1)[1].split("      - uses:", 1)[0]
assert "CONTROL_DIGEST: ${{ needs.image.outputs.image_digest }}" in subjects_step
subject_script = dedent(subjects_step.split("        run: |\n", 1)[1])
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work / "scripts").symlink_to(repo / "scripts", target_is_directory=True)
    manifests = [work / "dist/kubernetes/trstctl-agent-daemonset.yaml",
                 work / "dist/kubernetes/trstctl-issuer-controller.yaml", work / "trstctl-compose.yaml"]
    manifests[0].parent.mkdir(parents=True)
    for manifest in manifests:
        manifest.write_text(f"fixture for {manifest.name}\n")
    digest = hashlib.sha256(b"release image").hexdigest()
    image_name = "ghcr.io/ctlplne/trstctl"
    output = work / "output"
    env = dict(os.environ, GHCR_IMAGE=image_name, CONTROL_DIGEST=f"sha256:{digest}", GITHUB_OUTPUT=str(output))
    subprocess.run(["bash", "-c", subject_script], cwd=work, env=env, check=True)
    key, encoded = output.read_text().strip().split("=", 1)
    assert key == "encoded"
    assert base64.b64decode(encoded, validate=True).decode().splitlines() == [
        f"{digest}  {image_name}@sha256:{digest}",
        *(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in manifests),
    ]
    for manifest in manifests:
        value = manifest.read_bytes()
        manifest.unlink()
        output.unlink(missing_ok=True)
        attempt = subprocess.run(["bash", "-c", subject_script], cwd=work, env=env, capture_output=True)
        assert attempt.returncode != 0 and not output.exists(), manifest.name
        manifest.write_bytes(value)
assert "needs.compose-manifest.outputs.slsa_subjects" in jobs["image-provenance"]
assert "image-provenance" in jobs["compose-install"] and "gh release download" in jobs["compose-install"]
assert 'cmp compose-built/trstctl-compose.yaml compose-download/trstctl-compose.yaml' in jobs["compose-install"]
assert 'bash scripts/install-standalone.sh --compose "$GITHUB_REF_NAME"' in jobs["compose-install"]
assert "compose-install" in jobs["publish-release"] and "trstctl-compose.yaml" in jobs["publish-release"]

# Feed the publication check the same filenames as a tagged release. Dropping
# any platform's archive, direct download, SBOM or checksums must block publication.
check_downloads = repo / "scripts/release/check-standalone-downloads.sh"
expected = sorted(f"trstctl_1.2.3_{platform}{suffix}" for platform in platforms
                  for suffix in (".tar.gz", ".cdx.json", "_SHA256SUMS"))
expected.extend(["slsa-verifier-v0.1.2-darwin-amd64", "slsa-verifier-v0.1.2-LICENSE.txt",
                 "slsa-verifier-v0.1.2-THIRD_PARTY_NOTICES.txt"])
direct_downloads = [f"trstctl_{platform}.tar.gz" for platform in sorted(platforms)]
readme_start = (repo / "README.md").read_text().split("## The 60-second version")[0]
for name in direct_downloads:
    assert f"https://github.com/ctlplne/trstctl/releases/latest/download/{name}" in readme_start, name
# A filename census still passes when the Intel and ARM links are swapped.
for label, platform in (("Linux x86-64", "linux_amd64"), ("Linux ARM64", "linux_arm64"),
                        ("macOS Intel", "darwin_amd64"), ("macOS Apple silicon", "darwin_arm64")):
    urls = re.findall(r"\[" + re.escape(label) + r"\]\(([^)]+)\)", readme_start)
    assert urls == [f"https://github.com/ctlplne/trstctl/releases/latest/download/trstctl_{platform}.tar.gz"], label
assert any("scripts/install-standalone.sh" in line and line.endswith(' -- --start') for line in readme_start.splitlines())
assert "-- --start" in jobs["publish-release"]
required_assets = expected + direct_downloads
for omitted in [None, *required_assets]:
    assets = [name for name in required_assets if name != omitted]
    assets.append("trstctl-standalone.intoto.jsonl")
    proc = subprocess.run([check_downloads, "v1.2.3"], input="\n".join(assets),
                          text=True, capture_output=True)
    if omitted is None:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode != 0 and omitted in proc.stderr, omitted

# Run the actual upload step with a local draft. The four downloads must each
# return the bytes of their own native build. A changed download blocks the job.
upload = dedent(jobs["standalone-upload"].split("        run: |\n", 1)[1])
for corrupt in ("", direct_downloads[0]):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        stage = work / "dist" / "standalone"
        stage.mkdir(parents=True)
        (work / "scripts").symlink_to(repo / "scripts", target_is_directory=True)
        for name in expected:
            if not name.endswith("_SHA256SUMS"):
                (stage / name).write_bytes(name.encode())
        for platform in platforms:
            prefix = f"trstctl_1.2.3_{platform}"
            files = [f"{prefix}.tar.gz", f"{prefix}.cdx.json"]
            (stage / f"{prefix}_SHA256SUMS").write_text("".join(
                f"{hashlib.sha256((stage / f).read_bytes()).hexdigest()}  {f}\n" for f in files))
        gh = work / "gh"
        gh.write_text("""#!/usr/bin/env python3
import os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
draft = Path("draft")
if args[:3] == ["release", "upload", "v1.2.3"] and args[-1] == "--clobber":
    draft.mkdir()
    for path in args[3:-1]:
        shutil.copyfile(path, draft / Path(path).name)
elif args[:3] == ["release", "download", "v1.2.3"]:
    name = args[args.index("--pattern") + 1]
    target = Path(args[args.index("--output") + 1])
    shutil.copyfile(draft / name, target)
    if name == os.environ["CORRUPT"]:
        target.write_bytes(b"wrong platform archive")
else:
    raise SystemExit(1)
""")
        gh.chmod(0o755)
        env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"],
                   RUNNER_TEMP=temp, GITHUB_REF_NAME="v1.2.3", GITHUB_OUTPUT=str(work / "outputs"),
                   CORRUPT=corrupt)
        result = subprocess.run(["bash", "-c", upload], cwd=work, env=env, capture_output=True, text=True)
        if corrupt:
            assert result.returncode != 0 and corrupt in result.stdout + result.stderr, result
        else:
            assert result.returncode == 0, result.stderr
            subjects = (work / "standalone.subjects").read_text().splitlines()
            for platform in platforms:
                name = f"trstctl_{platform}.tar.gz"
                versioned = f"trstctl_1.2.3_{platform}.tar.gz"
                assert (work / name).read_bytes() == (stage / versioned).read_bytes()
                digest = hashlib.sha256((work / name).read_bytes()).hexdigest()
                assert f"{digest}  {name}" in subjects and f"{digest}  {versioned}" in subjects

# A failed public check can retry only the same tag, release ID and inventory.
publication = jobs["publish-release"]
assert publication.count("name: release-inventory-${{ needs.draft-release.outputs.release_id }}") == 2
assert "if: ${{ github.run_attempt > 1 }}" in publication
for step in ("Check the draft holds the binaries, evidence and every provenance file",
             "Save the draft inventory for signed-out checks", "Publish the release"):
    assert step + "\n        if: ${{ steps.published.outputs.verify_only != 'true' }}" in publication
assert "Restore the exact inventory from this run\n        if: ${{ steps.published.outputs.verify_only == 'true' }}" in publication
retry = publication.split("      - name: Identify a retry after publication\n", 1)[1].split("\n      - name:", 1)[0]
retry_script = dedent(retry.split("        run: |\n", 1)[1])
with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    gh = work / "gh"
    gh.write_text("""#!/usr/bin/env bash
set -eu
[[ "$*" == "api repos/ctlplne/trstctl/releases/42" ]]
printf '%s\\n' "$RESPONSE"
""")
    gh.chmod(0o755)
    output = work / "outputs"
    for tag, rid, draft, valid in [
        ("v1.2.3", 42, True, True), ("v1.2.3", 42, False, True),
        ("v1.2.3", 41, False, False), ("v1.2.4", 42, False, False), ("v1.2.3", 42, None, False),
    ]:
        output.write_text("")
        env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"], GITHUB_OUTPUT=str(output),
                   GITHUB_REPOSITORY="ctlplne/trstctl", GITHUB_REF_NAME="v1.2.3", RELEASE_ID="42",
                   RESPONSE=json.dumps({"tag_name": tag, "id": rid, "draft": draft}))
        result = subprocess.run(["bash", "-c", retry_script], env=env)
        assert (result.returncode == 0) == valid
        assert output.read_text().strip() == ("verify_only=true" if valid and not draft else "")

# A registry can require a separate login even when the release is public.
# Test the same upload command that publishes the chart from the signing job.
chart_stage = "Collect the signed Helm chart"
chart_step = "Attach the verified Helm chart to the draft"
for title in (chart_stage, chart_step):
    assert title + "\n        if: ${{ steps.published.outputs.verify_only != 'true' }}" in publication
assert publication.index(chart_stage) < publication.index(chart_step) < publication.index("Check the draft holds")
chart_download = publication.split("      - name: " + chart_stage + "\n", 1)[1].split("\n      - name:", 1)[0]
assert "name: trstctl-helm-chart\n" in chart_download and "path: ${{ runner.temp }}/chart" in chart_download
inventory = publication.split("      - name: Check the draft holds", 1)[1].split("\n      - name:", 1)[0]
# Compare all file producers with the exact digests used by their builders.
assert 'python3 -I scripts/release/check-draft-subjects.py "$manifest"' in inventory
assert 'EVIDENCE_HASHES: ${{ needs.release-evidence.outputs.hashes }}' in inventory
assert 'WINDOWS_SIGNED: ${{ needs.agent-windows.outputs.signed }}' in inventory
assert 'CONTROL_DIGEST: ${{ needs.image.outputs.image_digest }}' in inventory
for body in jobs.values():
    if "generator_generic_slsa3.yml@" in body:
        producer = re.search(r"(?m)^      base64-subjects: (.+)$", body).group(1)
        name = re.search(r"(?m)^      provenance-name: ([a-z-]+)\.intoto\.jsonl$", body).group(1)
        assert "SLSA_" + name.upper().replace("-", "_") + ": " + producer in inventory, name
subprocess.run(["python3", "-I", str(repo / "scripts/release/check-draft-subjects_selftest.py")], check=True)
required_assets = dedent(inventory.split("          missing=0\n", 1)[1])
# Get all names from the real loop, then replace each chart file with a near match.
env = dict(PATH=os.environ["PATH"], GITHUB_REF_NAME="v1.2.3")
list_names = required_assets.split("; do", 1)[0] + '; do echo "$name"; done'
names = subprocess.check_output(["bash", "-c", list_names], env=env, text=True).splitlines()
for absent in ("", "trstctl-1.2.3.tgz", "trstctl-1.2.3.tgz.sha256", "trstctl-helm-chart.intoto.jsonl"):
    assert not absent or absent in names
    assets = "\n".join(n.replace(".", "X") if n == absent else n for n in names)
    result = subprocess.run(["bash", "-c", "set -eu\nmissing=0\n" + required_assets],
                            env=dict(env, assets=assets), capture_output=True, timeout=15)
    assert (result.returncode == 0) == (not absent), (absent, result.stderr)
    if absent:
        assert f"missing {absent}" in result.stdout.decode()
chart_job = publication.split("      - name: " + chart_step + "\n", 1)[1].split("\n      - name:", 1)[0]
assert "CHART_SUBJECTS: ${{ needs.helm-chart.outputs.slsa_subjects }}" in chart_job
chart_command = dedent(chart_job.split("        run: |\n", 1)[1])
for failure in ("", "wrong-tag", "already-public", "wrong-release", "missing", "changed", "bad-checksum", "bad-download"):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / "scripts").symlink_to(repo / "scripts", target_is_directory=True)
        stage = work / "chart"
        stage.mkdir()
        name = "trstctl-1.2.3.tgz"
        archive = stage / name
        archive.write_bytes(b"chart archive")
        sums = stage / (name + ".sha256")
        sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + name + "\n")
        if failure == "bad-checksum":
            sums.write_text("0" * 64 + "  " + name + "\n")
        subjects = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in (archive, sums))
        if failure == "missing":
            sums.unlink()
        if failure == "changed":
            archive.write_bytes(b"replacement chart")
            sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + name + "\n")
        gh = work / "gh"
        gh.write_text("""#!/usr/bin/env python3
import os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
if args == ["api", "repos/ctlplne/trstctl/releases/42"]:
    print(os.environ["RELEASE"])
elif args[:3] == ["release", "upload", "v1.2.3"] and args[-1] == "--clobber":
    Path("draft").mkdir()
    for file in args[3:-1]:
        shutil.copyfile(file, Path("draft") / Path(file).name)
elif args[:3] == ["release", "download", "v1.2.3"]:
    name = args[args.index("--pattern") + 1]
    out = Path(args[args.index("--output") + 1])
    shutil.copyfile(Path("draft") / name, out)
    if os.environ["FAILURE"] == "bad-download":
        out.write_bytes(b"corrupt")
else:
    raise SystemExit(1)
""")
        gh.chmod(0o755)
        metadata = {"draft": failure != "already-public", "id": 41 if failure == "wrong-release" else 42,
                    "tag_name": "v1.2.4" if failure == "wrong-tag" else "v1.2.3"}
        env = dict(PATH=temp + os.pathsep + os.environ["PATH"], RUNNER_TEMP=temp, RELEASE_ID="42",
                   GITHUB_REPOSITORY="ctlplne/trstctl", GITHUB_REF_NAME="v1.2.3",
                   CHART_SUBJECTS=base64.b64encode(subjects.encode()).decode(),
                   FAILURE=failure, RELEASE=json.dumps(metadata))
        result = subprocess.run(["bash", "-c", chart_command], cwd=work, env=env, capture_output=True, timeout=15)
        assert (result.returncode == 0) == (not failure), (failure, result.stderr)
        if not failure:
            assert {p.name for p in (work / "draft").iterdir()} == {name, sums.name}
            for path in (archive, sums):
                assert path.read_bytes() == (work / "draft" / path.name).read_bytes()
        elif failure != "bad-download":
            assert not (work / "draft").exists(), failure

# Exercise the publication shell step against a local release. Each link in the
# published notes must address an exact file checked above, including the tag.
publish = jobs["publish-release"].split("      - name: Publish the release\n", 1)[1]
publish, public = publish.split("      - name: Verify public downloads and anonymous Compose pulls\n", 1)
assert 'GH_TOKEN' not in public and 'github.token' not in public
assert 'python3 scripts/release/check-public-downloads.py "$GITHUB_REPOSITORY" "$GITHUB_REF_NAME" "$RUNNER_TEMP/release-assets.json"' in public
assert 'set -euo pipefail' in public
assert 'manifest="$RUNNER_TEMP/release-assets.json"' in jobs["publish-release"]
subprocess.run(["python3", str(repo / "scripts/release/check-public-downloads_selftest.py")], check=True)

guide_check = '      - name: Verify the public installer pinned by the three guides'
assert publication.index(guide_check) < publication.index("      - name: Publish the release")
guide_step = publication.split(guide_check, 1)[1].split("      - name:", 1)[0]
assert 'python3 -I scripts/release/check-public-installers.py "$GITHUB_REPOSITORY" "$GITHUB_REF_NAME" --check-guides' in guide_step
assert all(term not in guide_step for term in ('continue-on-error', 'GH_TOKEN', 'github.token', 'if:'))
# Run the same byte comparison on a candidate before tagging. The synthetic
# downloader tests cannot tell us which script is actually at the pinned URL.
helm_lane = ci.split("\n  helm:\n", 1)[1]
helm_lane = re.split(r"\n  [a-zA-Z0-9_-]+:\n", helm_lane, maxsplit=1)[0]
assert helm_lane.count(guide_check) == 1
pretag_step = helm_lane.split(guide_check, 1)[1].split("      - name:", 1)[0]
assert pretag_step.strip() == 'run: python3 -I scripts/release/check-public-installers.py "$GITHUB_REPOSITORY" "$GITHUB_REF_NAME" --check-guides'
# Both public installers must issue a first certificate and support a
# second login on a native Linux runner. Retry the
# checks against the same published tag even if only this last step failed.
browser_step = '      - name: Verify public installers through first issuance and returning sign-in'
assert publication.index(browser_step) > publication.index('python3 scripts/release/check-public-downloads.py')
installer_check = publication.split(browser_step, 1)[1].split('      - name:', 1)[0]
assert 'python3 -I scripts/release/check-public-installers.py "$GITHUB_REPOSITORY" "$GITHUB_REF_NAME"' in installer_check
assert all(term not in installer_check for term in ('continue-on-error', 'TRSTCTL_RELEASE_DIR', 'GH_TOKEN', 'if:'))
subprocess.run(["python3", "-I", str(repo / "scripts/release/check-public-installers_selftest.py")], check=True)
subprocess.run(["python3", "-I", str(repo / "scripts/release/manual-install_selftest.py")], check=True)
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
    # The operator picks a platform by table row and CPU column.
    assert "| Platform | AMD64 (Intel or AMD) | ARM64 |" in notes.splitlines()
    for label, system in (("Linux", "linux"), ("macOS", "darwin")):
        rows = [line for line in notes.splitlines() if line.startswith(f"| {label} |")]
        assert len(rows) == 1, label
        assert re.findall(r"\[Download\]\(([^)]+)\)", rows[0]) == [
            f"{base}trstctl_1.2.3_{system}_{arch}.tar.gz" for arch in ("amd64", "arm64")
        ], label
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    launcher = f"https://raw.githubusercontent.com/ctlplne/trstctl/{commit}/scripts/install-standalone.sh"
    commands = [line for line in notes.splitlines() if line.startswith("installer=$(")]
    assert len(commands) == 2
    for command, mode in zip(commands, ("start", "compose")):
        assert f'"{launcher}"' in command and command.endswith(f' -- --{mode} "v1.2.3"'), mode
    assert f"]({base}trstctl-compose.yaml)" in notes
    assert f"]({base}trstctl-standalone.intoto.jsonl)" in notes
    for name in ("trstctl-1.2.3.tgz", "trstctl-1.2.3.tgz.sha256", "trstctl-helm-chart.intoto.jsonl"):
        assert f"]({base}{name})" in notes, name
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
