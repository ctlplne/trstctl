#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Build and test the Core from a copy of the source with ee/ deleted.

The copy has no ee/ and no committed console build. The script downloads the
documented dependencies, builds the console and every program as
docs/build-from-source.md says, checks that nothing of the paid code is in the
result (no linked package, no text of a paid message, no paid SQL, no source
map) and runs the tests. It prints every skipped test. A test may skip because
it reads the commercial code; any other skip has to happen in the whole
repository too, and the script runs the test there to see that.

Usage: scripts/ci/core-from-source.py [--part PART] [--shard I/N] [--work DIRECTORY]

PART is one of:
  all       everything below, one after the other (the default)
  build     programs, what they hold and the build order
  checks    go vet and live correctness/resource tests; speed remains reported
  console   the console's own tests and the check of the Core console
  packages  shard I of N of the Go tests, without internal/server
  server    slice I of N of the tests of internal/server
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from core_tree import ROOT, copy_core, source_files

PROGRAMS = ("trstctl", "trstctl-signer", "trstctl-agent", "trstctl-cli", "trstctl-operator")
MODULE = "trstctl.com/trstctl"
SERVER = f"{MODULE}/internal/server"
# The sentence of internal/testutil/repotree.
NO_PAID_CODE = "this check reads the commercial code, which this copy of the source does not have"
REQUIRE_PAID = "TRSTCTL_REQUIRE_PAID_CODE"


def environment(core: bool) -> dict[str, str]:
    """The environment of a build or test, of the Core or of the whole repository.

    Tests build and run the programs themselves, with a plain "go build". The tag
    has to reach those commands too, so it is in GOFLAGS and not only on our own
    command lines.
    """
    env = dict(os.environ)
    flags = [f for f in env.get("GOFLAGS", "").split() if not f.startswith("-tags=")]
    if core:
        env.pop(REQUIRE_PAID, None)
        flags.append("-tags=trstctl_core")
    else:
        env[REQUIRE_PAID] = "1"
    env["GOFLAGS"] = " ".join(flags)
    return env


def run(cwd: Path, *command: str, core: bool = True, **extra: str) -> None:
    print("+", " ".join(command[:8]), flush=True)
    subprocess.run(command, cwd=cwd, check=True, env=environment(core) | extra)


def output(cwd: Path, *command: str, stdin: str | None = None) -> str:
    return subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True,
                          input=stdin, env=environment(True)).stdout


def build_console(tree: Path, core: bool = True) -> None:
    run(tree / "web", "npm", "ci", core=core)
    run(tree / "web", "npm", "run", "build", core=core)
    if "Console not built." in (tree / "internal/webui/dist/index.html").read_text():
        raise SystemExit("the console build wrote no page")
    # A test compares the console in the programs with the source it came from.
    run(tree, "scripts/ci/web-source-digest.sh", "--write", core=core)


def build(tree: Path, out: Path, core: bool = True) -> None:
    for name in PROGRAMS:
        run(tree, "go", "build", "-trimpath", "-buildvcs=false",
            "-o", str(out / name), f"./cmd/{name}", core=core, CGO_ENABLED="0")


def result_bytes(tree: Path, out: Path) -> dict[str, bytes]:
    """What a build made: the programs and the console that they embed."""
    dist = tree / "internal/webui/dist"
    made = {f"console/{p.relative_to(dist)}": p.read_bytes() for p in dist.rglob("*") if p.is_file()}
    made |= {f"bin/{name}": (out / name).read_bytes() for name in PROGRAMS}
    return made


def differences(want: dict[str, bytes], got: dict[str, bytes]) -> list[str]:
    return ([f"missing {n}" for n in sorted(want.keys() - got.keys())]
            + [f"left over {n}" for n in sorted(got.keys() - want.keys())]
            + [f"different {n}" for n in sorted(want.keys() & got.keys()) if want[n] != got[n]])


def copy_paid_code(tree: Path) -> None:
    for name in source_files():
        if name.startswith("ee/"):
            (tree / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, tree / name)


def check_build_order(work: Path, core_tree: Path, core_out: Path) -> list[str]:
    """A Core build after an official one, and an official build after a Core
    one, in the same folder give the same bytes as from an empty folder."""
    core = result_bytes(core_tree, core_out)
    folder, out = work / "official", work / "official-bin"
    out.mkdir()
    copy_core(folder)
    copy_paid_code(folder)
    build_console(folder, core=False)
    build(folder, out, core=False)
    official = result_bytes(folder, out)
    if official == core:
        raise SystemExit("the official build equals the Core build; the comparison would prove nothing")

    shutil.rmtree(folder / "ee")
    build_console(folder)
    build(folder, out)
    findings = [f"Core build after an official build: {d}" for d in differences(core, result_bytes(folder, out))]

    copy_paid_code(core_tree)
    try:
        build_console(core_tree, core=False)
        build(core_tree, core_out, core=False)
        findings += [f"official build after a Core build: {d}"
                     for d in differences(official, result_bytes(core_tree, core_out))]
    finally:
        shutil.rmtree(core_tree / "ee")
    build_console(core_tree)
    build(core_tree, core_out)
    return findings


def index(tree: Path) -> None:
    """Some guards read the Git index, so the copy gets one of its own. A test
    of the chart also reads the release tags, which the copy borrows."""
    run(tree, "git", "init", "-q")
    common = Path(output(ROOT, "git", "rev-parse", "--path-format=absolute", "--git-common-dir").strip())
    (tree / ".git/objects/info/alternates").write_text(f"{common / 'objects'}\n")
    tags = output(ROOT, "git", "for-each-ref", "--format=create %(refname) %(objectname)", "refs/tags")
    output(tree, "git", "update-ref", "--stdin", stdin=tags)
    files = [str(p.relative_to(tree)) for p in tree.rglob("*")
             if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts]
    subprocess.run(["git", "update-index", "--add", "-z", "--stdin"], cwd=tree, check=True,
                   input="\0".join(files).encode())


class Results:
    """What the test2json events of one or more go test runs said."""

    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []
        self.skipped: dict[tuple[str, str], str] = {}
        self._output: dict[tuple[str, str], list[str]] = {}

    def add(self, line: str) -> None:
        try:
            event = json.loads(line)
        except ValueError:
            print(line.rstrip(), flush=True)
            return
        action = event.get("Action")
        package, test = event.get("Package") or event.get("ImportPath", ""), event.get("Test", "")
        key = (package, test)
        if action in ("output", "build-output"):
            self._output.setdefault(key, []).append(event.get("Output", ""))
            return
        if action == "build-fail":
            print("".join(self._output.pop(key, [])), flush=True)
            self.failed.append(f"{package}: does not build")
            return
        if action not in ("pass", "fail", "skip"):
            return
        said = self._output.pop(key, [])
        if not test:
            if action == "fail":
                print("".join(said), flush=True)
                self.failed.append(package)
            print(f"{action} {package} ({event.get('Elapsed', 0)}s)", flush=True)
        elif action == "pass":
            self.passed += 1
            if any("INFORMATIONAL speed SLO miss" in text or "REPORT ONLY: fresh served" in text for text in said):
                print("".join(said), flush=True)
        elif action == "skip":
            reasons = re.findall(r"^\s*\S+_test\.go:\d+: (.*)$", "".join(said), re.M)
            self.skipped[key] = reasons[-1] if reasons else "".join(said).strip()
        else:
            print("".join(said), flush=True)
            self.failed.append(f"{package} {test}")


def go_test(cwd: Path, results: Results, *arguments: str, core: bool = True, speed_report_only: bool = False) -> bool:
    command = ["go", "test", "-json", "-count=1", "-timeout", "40m", *arguments]
    print("+", " ".join(command[:10]), flush=True)
    child_env = environment(core)
    child_env["TRSTCTL_PERF_REPORT_ONLY"] = "1" if speed_report_only else "0"
    with subprocess.Popen(command, cwd=cwd, env=child_env, stdout=subprocess.PIPE, text=True) as process:
        assert process.stdout is not None
        for line in process.stdout:
            results.add(line)
    return process.returncode == 0


def only(names: list[str]) -> str:
    return "^(" + "|".join(sorted(names)) + ")$"


def test_packages(tree: Path, shard: int, shards: int, results: Results) -> bool:
    perf = f"{MODULE}/scripts/perf/cmd/"
    listed = [p for p in output(tree, "go", "list", "./...").split()
              if p not in (SERVER, f"{MODULE}/internal/perf") and not p.startswith(perf)]
    # The same balance of the packages over the machines as in the other lanes.
    units = output(tree, sys.executable, "scripts/ci/go-test-shard.py", "--shard", str(shard), "--shards", str(shards),
                   "--weights", "scripts/ci/go-test-weights.json", "--max-unit-seconds", "360",
                   stdin="\n".join(listed)).split()
    plain = [u for u in units if "#" not in u]
    parallel = output(tree, "scripts/ci/go-package-parallelism.sh").strip()
    ok = go_test(tree, results, f"-p={parallel}", *plain) if plain else True
    for unit in (u for u in units if "#" in u):
        package, _, part = unit.partition("#")
        number, count = (int(n) for n in part.split("/"))
        names = sorted(n for n in output(tree, "go", "test", "-list", "^(Test|Example|Fuzz)", package).split("\n")
                       if re.match(r"(Test|Example|Fuzz)\w*$", n))
        ok = go_test(tree, results, "-run", only(names[number::count]), package) and ok
    return ok


def test_server(tree: Path, shard: int, shards: int, results: Results) -> bool:
    """The lane of internal/server, as ci.yml runs it for the whole repository."""
    if shard == 0:
        run(tree, "make", "test-extra-fairness")
    ok = subprocess.run(["make", "test-server", f"SERVER_SLICE={shard}", f"SERVER_SLICES={shards}",
                         "SERVER_COMPLEMENTARY_TIMEOUT=45m"], cwd=tree, env=environment(True)).returncode == 0
    for log in sorted(tree.glob(f"cover.out.server.{shard}.shards/part-*.ndjson")):
        for line in log.read_text().splitlines():
            results.add(line)
    return ok


def skips_of_the_core_alone(tree: Path, skipped: dict[tuple[str, str], str]) -> list[str]:
    """The skips that the whole repository does not have. Each is run there, and what runs
    there is tried in the Core once more: an image that could not be pulled for the first
    try skips a test, and has nothing to do with the paid code."""
    others = {key: reason for key, reason in skipped.items() if NO_PAID_CODE not in reason}
    if not others:
        return []
    if not (ROOT / "ee").is_dir():
        print(f"NOTE {len(others)} skips could not be compared: this checkout has no ee/")
        return []
    packages: dict[str, set[str]] = {}
    for package, test in others:
        packages.setdefault(package, set()).add(test.split("/")[0])
    there = Results()
    for package, names in sorted(packages.items()):
        go_test(ROOT, there, *race(package), "-run", only(list(names)), package, core=False)
    alone = {key: reason for key, reason in others.items() if key not in there.skipped}
    again = Results()
    for package in sorted({package for package, _ in alone}):
        names = {test.split("/")[0] for of, test in alone if of == package}
        if not go_test(tree, again, *race(package), "-run", only(list(names)), package):
            return [f"failed on the second try: {name}" for name in again.failed]
    return [f"{package} {test} skips only without ee/: {reason}"
            for (package, test), reason in sorted(alone.items()) if (package, test) in again.skipped]


def race(package: str) -> list[str]:
    """The lane of internal/server runs under the race detector, and some tests skip for that."""
    return ["-race"] if package == SERVER else []


def report(tree: Path, results: Results) -> list[str]:
    paid = sum(NO_PAID_CODE in reason for reason in results.skipped.values())
    print(f"\ntests: {results.passed} passed, {len(results.failed)} failed, {len(results.skipped)} skipped "
          f"({paid} because they read the commercial code)")
    for (package, test), reason in sorted(results.skipped.items()):
        print(f"SKIP {package.removeprefix(MODULE + '/')} {test}: {reason}")
    return [f"failed: {name}" for name in results.failed] + skips_of_the_core_alone(tree, results.skipped)


def linked_paid_packages(tree: Path) -> list[str]:
    deps = output(tree, "go", "list", "-deps", *(f"./cmd/{n}" for n in PROGRAMS)).split()
    return [p for p in deps if p == f"{MODULE}/ee" or p.startswith(f"{MODULE}/ee/")]


def paid_texts(root: Path = ROOT) -> set[str]:
    """Sentences and SQL lines that only paid code holds.

    A text counts when it is long, has several words and no free source file has
    it too. This finds paid code that reached the result by any road, such as a
    committed build output. It cannot find paid code without such a text.
    """
    paid: set[str] = set()
    for source in (root / "ee").rglob("*"):
        if source.suffix in (".go", ".ts", ".tsx") and not re.search(r"(_test\.go|\.test\.tsx?)$", source.name):
            text = source.read_text(errors="replace")
            paid.update(m for m in re.findall(r'"([^"\\\n%]{40,})"', text) if m.count(" ") >= 4)
        elif source.suffix == ".sql":
            paid.update(line.strip() for line in source.read_text().splitlines()
                        if len(line.strip()) >= 40 and not line.strip().startswith("--"))
    free = []
    for folder in ("cmd", "internal", "web/src", "clients", "migrations"):
        base = root / folder
        for source in base.rglob("*") if base.is_dir() else ():
            if source.suffix in (".go", ".ts", ".tsx", ".sql") and "dist" not in source.parts and source.is_file():
                free.append(source.read_text(errors="replace"))
    everything = "\n".join(free)
    return {text for text in paid if text not in everything}


def find_paid_texts(files: list[Path], texts: set[str]) -> list[str]:
    hits = []
    needles = [(text, text.encode()) for text in sorted(texts)]
    for path in files:
        body = path.read_bytes()
        hits.extend(f"{path.name}: {text!r}" for text, needle in needles if needle in body)
    return hits


def check_result(tree: Path, out: Path) -> list[str]:
    findings = [f"linked paid package {p}" for p in linked_paid_packages(tree)]
    dist = [p for p in (tree / "internal/webui/dist").rglob("*") if p.is_file()]
    findings += [f"source map in the console: {p.name}" for p in dist if p.suffix == ".map"]
    if not (ROOT / "ee").is_dir():
        print("NOTE this checkout has no ee/, so there are no paid texts to look for")
        return findings
    texts = paid_texts()
    if len(texts) < 50:
        raise SystemExit(f"found only {len(texts)} paid texts; the check would prove nothing")
    print(f"looking for {len(texts)} paid texts in {len(PROGRAMS)} programs and {len(dist)} console files")
    findings += [f"paid text in {hit}" for hit in find_paid_texts([out / n for n in PROGRAMS] + dist, texts)]
    return findings


def console_part(tree: Path) -> None:
    run(tree / "web", "npm", "test")
    run(tree / "web", "npm", "run", "check:core")


def build_part(work: Path, tree: Path, out: Path) -> list[str]:
    build(tree, out)
    findings = check_result(tree, out)
    if (ROOT / "ee").is_dir():
        findings += check_build_order(work, tree, out)
    return findings


def checks_part(tree: Path, results: Results) -> list[str]:
    run(tree, "go", "vet", "./...")
    # One package at a time: these tests measure time.
    perf = output(tree, "go", "list", "./internal/perf", "./scripts/perf/cmd/...").split()
    return [] if go_test(tree, results, "-p=1", *perf, speed_report_only=True) else ["the live performance tests failed"]


def shard_of(text: str) -> tuple[int, int]:
    number, _, count = text.partition("/")
    if not (number.isdigit() and count.isdigit() and int(number) < int(count)):
        raise argparse.ArgumentTypeError(f"{text!r} is not I/N with I from 0 to N-1")
    return int(number), int(count)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--part", choices=("all", "build", "checks", "console", "packages", "server"), default="all")
    parser.add_argument("--shard", type=shard_of, default=(0, 1), help="I/N, for the parts packages and server")
    parser.add_argument("--work", type=Path, help="keep the copy and the programs in this empty directory")
    args = parser.parse_args()
    work = (args.work or Path(tempfile.mkdtemp(prefix="trstctl-core-"))).resolve()
    tree, out = work / "core", work / "bin"
    out.mkdir(parents=True, exist_ok=True)
    try:
        copy_core(tree)
        run(tree, "go", "mod", "download")
        run(tree, "go", "mod", "verify")
        build_console(tree)
        index(tree)
        results, findings, ok = Results(), [], True
        if args.part in ("all", "console"):
            console_part(tree)
        if args.part in ("all", "build"):
            findings += build_part(work, tree, out)
        if args.part in ("all", "checks"):
            findings += checks_part(tree, results)
        if args.part in ("all", "packages"):
            ok = test_packages(tree, *args.shard, results) and ok
        if args.part in ("all", "server"):
            ok = test_server(tree, *args.shard, results) and ok
        findings += report(tree, results)
        if not ok and not results.failed:
            findings.append("a test run failed; see above")
        for finding in findings:
            print("FAIL", finding)
        print("core-from-source:", "FAIL" if findings else "OK")
        return 1 if findings else 0
    finally:
        if not args.work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
