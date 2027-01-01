#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run one package lane's units (scripts/ci/go-test-shard.py) under race detection and merged coverage.

Plain packages run first, in one `go test` with the lane's package parallelism. Then each sliced package's test
program is built, one at a time, and a slice `<package>#<i>/<K>` runs every K-th name of its sorted test list from i
with an anchored -test.run; at most --parallelism slices run at once, and each one's output is printed when it ends.
The phases never overlap, and a program is linked once for its list and its slices: linking a race-instrumented
program with the coverage of the whole module is the memory peak, and two links side by side exhausted CI runners
(CI 41439816582 mid-compile, CI 51936135968 and 51967096036 at the start of two slices, CI 52211393470 among the plain
packages). So the plain packages link one at a time too (scripts/ci/one-link-at-a-time.sh). Every invocation's coverage
profile must exist and be atomic; they merge into --coverprofile. The exit status is non-zero if any invocation
failed, and the summary names it. Plain tests expose Go's named JSON outcomes; sliced programs use the same
Go tool's test2json protocol. Every selected slice name must have one run and pass/skip outcome before its
coverage is merged, and a skip remains visible with its original output and reason.
"""
import argparse
from collections import Counter
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from go_coverage import merge_profiles, valid_profile

ONE_LINK = Path(__file__).resolve().with_name("one-link-at-a-time.sh")
TEST_NAME = re.compile(r"^(Test|Example|Fuzz)\w*$")


def parse_units(units):
    plain, slices = [], []
    for unit in units:
        package, sep, spec = unit.partition("#")
        if not sep:
            plain.append(package)
            continue
        index, _, count = spec.partition("/")
        if not (index.isdigit() and count.isdigit() and 0 <= int(index) < int(count)):
            raise ValueError(f"bad test slice unit {unit!r}")
        slices.append((package, int(index), int(count)))
    return plain, slices


def slice_names(names, index, count):
    return sorted(names)[index::count]


def run_pattern(names):
    return "^(" + "|".join(names) + ")$"


def slice_outcomes(log, package, names):
    """Require every selected top-level test to run and finish; a named skip stays a skip."""
    expected, started, terminal, packages = set(names), Counter(), {}, []
    if not expected or len(expected) != len(names):
        raise ValueError("slice needs distinct selected tests")
    with log.open() as source:
        for line in source:
            try:
                event = json.loads(line)
            except ValueError as error:
                raise ValueError("slice output is not test2json") from error
            if not isinstance(event, dict) or event.get("Package") != package:
                raise ValueError("slice output has a different package")
            action, name = event.get("Action"), event.get("Test", "")
            if not isinstance(name, str) or action not in ("start", "run", "pause", "cont", "pass", "bench", "output", "skip"):
                raise ValueError("slice reports a failed or malformed outcome")
            if name:
                if name.split("/", 1)[0] not in expected:
                    raise ValueError("slice ran an unselected test")
                if "/" not in name:
                    if action == "run":
                        started[name] += 1
                    elif action in ("pass", "skip"):
                        if name in terminal:
                            raise ValueError("slice repeats a terminal test outcome")
                        terminal[name] = action
            elif action in ("pass", "skip"):
                packages.append(action)
    if started != Counter({name: 1 for name in expected}) or set(terminal) != expected or packages != ["pass"]:
        raise ValueError("slice did not report every selected test and one successful package outcome")
    return Counter(terminal.values())


def build_program(go, package, coverpkg, folder):
    """Build a package's race + coverage test program. Returns it with the directory and environment `go test` would
    run it in, or None and what the build said."""
    folder.mkdir()
    program = folder / (package.rsplit("/", 1)[-1] + ".test")
    build = subprocess.run([go, "test", "-c", "-race", "-covermode=atomic", f"-coverpkg={coverpkg}", "-o", str(program), package],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if build.returncode != 0 or not program.exists():
        return None, build.stdout
    workdir = subprocess.run([go, "list", "-f", "{{.Dir}}", package], capture_output=True, text=True, check=True).stdout.strip()
    # go test puts its own toolchain first on PATH, so a test that runs `go build` gets the matching compiler.
    goroot = subprocess.run([go, "env", "GOROOT"], cwd=workdir, capture_output=True, text=True, check=True).stdout.strip()
    env = {**os.environ, "GOROOT": goroot, "PWD": workdir, "PATH": os.path.join(goroot, "bin") + os.pathsep + os.environ.get("PATH", "")}
    return (program, workdir, env), ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--parallelism", type=int, required=True)
    parser.add_argument("--timeout", required=True)
    parser.add_argument("--coverpkg", required=True)
    parser.add_argument("--coverprofile", required=True)
    parser.add_argument("units", nargs="+")
    args = parser.parse_args()
    plain, slices = parse_units(args.units)
    base = [args.go, "test", "-json", "-race", "-count=1", f"-timeout={args.timeout}", "-covermode=atomic", f"-coverpkg={args.coverpkg}"]
    output = Path(args.coverprofile)
    output.unlink(missing_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="go-test-units-"))
    try:
        finished = []  # (label, exit code, profile, log path or None)
        if plain:
            profile = scratch / "plain.cover"
            print(f">> go test {len(plain)} packages (race + merged first-party coverage, -p={args.parallelism})", flush=True)
            code = subprocess.call(base + [f"-p={args.parallelism}", f"-toolexec={ONE_LINK}", f"-coverprofile={profile}"] + plain)
            finished.append(("packages", code, profile, None))
        built, queued, empty = {}, [], []
        for n, (package, index, count) in enumerate(slices):
            if package not in built:
                target, said = build_program(args.go, package, args.coverpkg, scratch / f"program-{n}")
                if target is None:
                    print(said, flush=True)
                    print(f"FAIL: could not build the tests of {package} to slice it", flush=True)
                    return 1
                program, workdir, env = target
                result = subprocess.run([str(program), "-test.list", "^(Test|Example|Fuzz)"], cwd=workdir, env=env, capture_output=True, text=True)
                names = [line.strip() for line in result.stdout.splitlines() if TEST_NAME.match(line.strip())]
                if result.returncode != 0 or not names or len(names) != len(set(names)):
                    print(result.stdout + result.stderr, flush=True)
                    print(f"FAIL: could not list the tests of {package} to slice it", flush=True)
                    return 1
                built[package] = (names, *target)
            names, program, workdir, env = built[package]
            mine = slice_names(names, index, count)
            label = f"{package} slice {index} of {count} ({len(mine)} of {len(names)} tests)"
            if not mine:
                print(f">> {label}: nothing to run", flush=True)
                empty.append(label)
                continue
            # Tests put helper programs beside their own executable, so every slice has it under its own directory.
            own = scratch / f"slice-{n}" / program.name
            own.parent.mkdir()
            os.link(program, own)
            command = [args.go, "tool", "test2json", "-t", "-p", package, str(own), "-test.v=test2json",
                       "-test.count=1", "-test.paniconexit0", f"-test.timeout={args.timeout}",
                       "-test.run=" + run_pattern(mine), f"-test.coverprofile={scratch / f'slice-{n}.cover'}"]
            queued.append((label, command, workdir, env, scratch / f"slice-{n}.cover", scratch / f"slice-{n}.log", package, mine))
        running = []
        for label, command, workdir, env, profile, log, package, mine in queued:
            while sum(1 for _, process, *_ in running if process.poll() is None) >= max(1, args.parallelism):
                time.sleep(0.2)
            print(f">> go test {label}", flush=True)
            with open(log, "w") as sink:
                running.append((label, subprocess.Popen(command, cwd=workdir, env=env, stdout=sink, stderr=subprocess.STDOUT), profile, log, package, mine))
        for label, process, profile, log, package, mine in running:
            code = process.wait()
            print(f">> {label}: exit={code}", flush=True)
            print(log.read_text(), end="", flush=True)
            try:
                outcomes = slice_outcomes(log, package, mine)
                print(f">> {label}: named outcomes pass={outcomes['pass']} skip={outcomes['skip']}", flush=True)
            except ValueError as error:
                print(f"FAIL: {label}: {error}", flush=True)
                code = code or 1
            finished.append((label, code, profile, log))
        if not finished:
            print("FAIL: package lane: no test invocation executed; empty slices are not a full pass", flush=True)
            return 1
        failed = [label for label, code, _, _ in finished if code != 0]
        profiles = [profile for _, _, profile, _ in finished]
        bad = [str(p) for p in profiles if not valid_profile(p)]
        if not failed and not bad:
            merge_profiles(profiles, output)
        if failed or bad:
            print(f"FAIL: package lane: failed {failed}; missing or non-atomic coverage {bad}", flush=True)
            return 1
        print(f">> package lane: {len(finished)} test invocations completed successfully; {len(empty)} empty slices not executed; named pass/fail/skip records above; coverage merged into {output}", flush=True)
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
