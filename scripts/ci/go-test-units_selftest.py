#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Exercise the package-lane runner and the shard picker's test slices without a Go build."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tracemalloc
import unittest

from go_coverage import merge_profiles, valid_profile

HERE = Path(__file__).parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


units = load("go_test_units", "go-test-units.py")
shard = load("go_test_shard", "go-test-shard.py")

# A fake `go`: `test -c` writes a program that is this same script with the package's name, and logs the build and
# whether another was going on. A program lists its tests or runs them; so does `go test`. The fake test2json tool
# forwards named JSON outcomes from its controlled binary. A run records selected names, writes atomic coverage,
# and can expose skips, a native failure, or a zero-exit incomplete/failed result independently.
FAKE_GO = r'''
import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
args = sys.argv[1:]
log = os.environ["FAKE_LOG"]
tests = {"example/big": ["TestA", "TestB", "TestC", "TestD", "TestE", "ExampleF"], "example/large": ["TestL", "TestM"],
         "example/small": ["TestS"], "example/other": ["TestO"]}
me = Path(sys.argv[0])
if args[:2] == ["tool", "test2json"]:
    assert args[2:4] == ["-t", "-p"] and "-test.v=test2json" in args[6:]
    with open(log + ".wrappers", "a") as f:
        f.write(json.dumps(args) + "\n")
    sys.exit(subprocess.call(args[5:]))
if args[:2] == ["test", "-c"]:
    out = Path(args[args.index("-o") + 1])
    busy = Path(log + ".building")
    with open(log + ".builds", "a") as f:
        f.write(args[-1] + (" beside another" if busy.exists() else "") + "\n")
    busy.touch()
    time.sleep(0.05)
    shutil.copy2(me, out)
    busy.unlink()
    sys.exit(1 if os.environ.get("FAKE_NO_BUILD") == "1" else 0)
if args[:1] == ["env"]:
    print("/fake/goroot")
    sys.exit(0)
if args[:1] == ["list"]:
    print(Path(log).parent)
    sys.exit(0)
if me.name.endswith(".test"):
    if os.environ["GOROOT"] != "/fake/goroot" or not os.environ["PATH"].startswith("/fake/goroot/bin") or Path.cwd().resolve() != Path(log).parent.resolve():
        sys.exit("not in the place go test would run it")
    args.append("example/" + me.name[:-len(".test")])
if "-test.list" in args:
    print("\n".join(tests[args[-1]]))
    sys.exit(0)
if args[:1] == ["test"]:
    assert "-json" in args, "plain test output must expose named outcomes"
    Path(log + ".toolexec").write_text("".join(a.split("=", 1)[1] for a in args if a.startswith("-toolexec=")))
pattern = next((a.split("=", 1)[1] for a in args if a.startswith("-test.run=")), None)
profile = next(a.split("=", 1)[1] for a in args if a.startswith(("-coverprofile=", "-test.coverprofile=")))
pkgs = [a for a in args if a.startswith("example/")]
if me.name.endswith(".test"):
    helper = me.parent / "helper"  # two slices of one package must not meet here
    if helper.exists():
        sys.exit("another slice runs in the same directory")
    helper.touch()
    time.sleep(0.1)
ran = []
for pkg in pkgs:
    ran += [pkg + "." + t for t in tests[pkg] if pattern is None or re.fullmatch(pattern, t)]
if os.environ.get("FAKE_ZERO_RUN") == "1":
    ran = []
with open(log, "a") as f:
    f.write(" ".join(ran) + "\n")
if os.environ.get("FAKE_NO_PROFILE") != "1":
    with open(profile, "w") as f:
        f.write("mode: atomic\n" + "".join(r + ".go:1.1,2.2 1 1\n" for r in ran))
failing = os.environ.get("FAKE_FAIL", "")
failed = bool(failing and any(r.endswith("." + failing) for r in ran))
for pkg in pkgs:
    print(json.dumps({"Action": "start", "Package": pkg}))
    for selected in ran:
        selected_pkg, name = selected.rsplit(".", 1)
        if selected_pkg != pkg or name == os.environ.get("FAKE_HIDE_OUTCOME"):
            continue
        print(json.dumps({"Action": "run", "Package": pkg, "Test": name}))
        action = "fail" if name in (failing, os.environ.get("FAKE_FAILED_OUTCOME")) else "skip" if name == os.environ.get("FAKE_SKIP") else "pass"
        if action == "skip":
            print(json.dumps({"Action": "output", "Package": pkg, "Test": name, "Output": "    fixture_test.go:42: native fixture unavailable\n"}))
        print(json.dumps({"Action": action, "Package": pkg, "Test": name}))
        if name == os.environ.get("FAKE_REPEAT_OUTCOME"):
            print(json.dumps({"Action": action, "Package": pkg, "Test": name}))
    print(json.dumps({"Action": "fail" if failed else "pass", "Package": pkg}))
sys.exit(1 if failed else 0)
'''


class UnitsTests(unittest.TestCase):
    def test_large_profiles_preserve_counts_with_bounded_memory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second, output = (root / name for name in ("first", "second", "merged"))
            row = b"example/one.go:1.1,2.2 1 17\n"
            with first.open("wb") as src:
                src.write(b"mode: atomic\n")
                block = row * 8192
                for _ in range(64):
                    src.write(block)
            second.write_bytes(b"mode: atomic\r\nexample/two.go:1.1,2.2 1 42\r\n")
            tracemalloc.start()
            try:
                merge_profiles([first, second], output, require_rows=True)
                self.assertLess(tracemalloc.get_traced_memory()[1], 4 << 20)
            finally:
                tracemalloc.stop()
            with first.open("r") as original, output.open("r") as merged:
                for chunk in iter(lambda: original.read(256 * 1024), ""):
                    self.assertEqual(merged.read(len(chunk)), chunk)
                self.assertEqual(merged.read(), "example/two.go:1.1,2.2 1 42\n")

    def test_invalid_last_profile_never_replaces_the_last_complete_merge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, last, output = (root / name for name in ("first", "last", "merged"))
            first.write_text("mode: atomic\na.go:1.1,2.2 1 1\n")
            output.write_text("previous complete profile")
            for body in ("mode: set\na.go:1.1,2.2 1 2\n", "mode: atomic\n"):
                last.write_text(body)
                self.assertFalse(valid_profile(last, require_rows=True))
                with self.assertRaises(ValueError):
                    merge_profiles([first, last], output, require_rows=True)
                self.assertEqual(output.read_text(), "previous complete profile")
                self.assertEqual(set(root.iterdir()), {first, last, output})

    def run_lane(self, unit_args, env=None):
        with tempfile.TemporaryDirectory(prefix="units-selftest-") as directory:
            root = Path(directory)
            fake = root / "fake-go"
            fake.write_text("#!" + sys.executable + "\n" + FAKE_GO)
            fake.chmod(0o700)
            log, out = root / "ran.log", root / "cover.out.main.0"
            result = subprocess.run([sys.executable, str(HERE / "go-test-units.py"), "--go", str(fake), "--parallelism", "2",
                                     "--timeout", "1m", "--coverpkg", "./...", "--coverprofile", str(out), *unit_args],
                                    env={**os.environ, "FAKE_LOG": str(log), **(env or {})}, capture_output=True, text=True)
            ran = log.read_text().split() if log.exists() else []
            builds = Path(str(log) + ".builds")
            self.builds = builds.read_text().splitlines() if builds.exists() else []
            toolexec = Path(str(log) + ".toolexec")
            self.toolexec = toolexec.read_text() if toolexec.exists() else ""
            wrappers = Path(str(log) + ".wrappers")
            self.wrappers = [json.loads(line) for line in wrappers.read_text().splitlines()] if wrappers.exists() else []
            return result, ran, out.read_text() if out.exists() else None

    def test_slices_run_every_test_once_beside_the_plain_packages(self):
        result, ran, profile = self.run_lane(["example/small", "example/other", "example/big#0/2", "example/big#1/2"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        big = sorted(r for r in ran if r.startswith("example/big."))
        self.assertEqual(big, ["example/big." + t for t in sorted(["TestA", "TestB", "TestC", "TestD", "TestE", "ExampleF"])])
        self.assertEqual(len(big), len(set(big)))
        self.assertIn("example/small.TestS", ran)
        self.assertTrue(profile.startswith("mode: atomic\n") and profile.count("mode:") == 1 and "example/big.TestA.go" in profile)

    def test_a_sliced_package_is_built_once_and_alone(self):
        result, ran, _ = self.run_lane(["example/large#0/2", "example/big#0/2", "example/big#1/2", "example/large#1/2"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(self.builds), ["example/big", "example/large"])
        self.assertEqual(len(ran), 8)
        self.assertEqual(len(self.wrappers), 4)
        self.assertTrue(all(argv[:4] == ["tool", "test2json", "-t", "-p"] and "-test.v=test2json" in argv for argv in self.wrappers))

    def test_plain_and_sliced_skips_are_named_with_their_reason(self):
        for unit, name, package in [("example/small", "TestS", "example/small"), ("example/big#2/3", "TestB", "example/big")]:
            with self.subTest(unit=unit):
                result, _, profile = self.run_lane([unit], {"FAKE_SKIP": name})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                events = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
                self.assertTrue(any(event.get("Action") == "skip" and event.get("Test") == name and event.get("Package") == package for event in events))
                self.assertTrue(any("native fixture unavailable" in event.get("Output", "") and event.get("Test") == name for event in events))
                self.assertIsNotNone(profile)

    def test_an_all_skipped_selected_slice_keeps_its_explicit_skip(self):
        result, _, profile = self.run_lane(["example/large#0/2"], {"FAKE_SKIP": "TestL"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("named outcomes pass=0 skip=1", result.stdout)
        self.assertIsNotNone(profile)

    def test_zero_exit_sliced_execution_without_selected_outcomes_fails(self):
        result, _, profile = self.run_lane(["example/big#2/3"], {"FAKE_ZERO_RUN": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not report every selected test", result.stdout)
        self.assertIsNone(profile)

    def test_zero_exit_failed_or_incomplete_or_repeated_slice_is_not_a_pass(self):
        for control in ["FAKE_FAILED_OUTCOME", "FAKE_HIDE_OUTCOME", "FAKE_REPEAT_OUTCOME"]:
            with self.subTest(control=control):
                result, _, profile = self.run_lane(["example/big#2/3"], {control: "TestB"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("FAIL: package lane", result.stdout)
                self.assertIsNone(profile)

    def test_a_lane_with_only_empty_slices_is_not_a_full_pass(self):
        result, _, profile = self.run_lane(["example/large#2/3"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("empty slices are not a full pass", result.stdout)
        self.assertIsNone(profile)

    def test_the_plain_packages_link_one_at_a_time(self):
        result, _, _ = self.run_lane(["example/small", "example/other"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.toolexec, str(units.ONE_LINK))
        with tempfile.TemporaryDirectory(prefix="one-link-") as directory:
            root = Path(directory)
            for name in ("link", "compile"):
                tool = root / name
                tool.write_text(f'#!/bin/sh\nset -eu\nif [ "$1" = fail ]; then exit 7; fi\n'
                                f'mkdir "{root}/{name}.busy" 2>/dev/null || echo "$1" >> "{root}/{name}.beside"\n'
                                f'sleep 0.3\nrmdir "{root}/{name}.busy" 2>/dev/null || true\necho "$1" >> "{root}/{name}.ran"\n')
                tool.chmod(0o700)
            env = {**os.environ, "TMPDIR": directory}
            for name in ("link", "compile"):
                together = [subprocess.Popen([str(units.ONE_LINK), str(root / name), f"package {n}"], env=env) for n in range(3)]
                self.assertEqual([one.wait() for one in together], [0, 0, 0])
                self.assertEqual(sorted((root / f"{name}.ran").read_text().splitlines()), ["package 0", "package 1", "package 2"])
                self.assertEqual(subprocess.call([str(units.ONE_LINK), str(root / name), "fail"], env=env), 7)
            self.assertTrue((root / "compile.beside").exists(), "the other tools wait for nobody")
            if shutil.which("flock"):
                self.assertFalse((root / "link.beside").exists(), "two linkers ran side by side")

    def test_a_package_that_does_not_build_fails_the_lane(self):
        result, ran, profile = self.run_lane(["example/big#0/2"], {"FAKE_NO_BUILD": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not build the tests of example/big", result.stdout)
        self.assertEqual((ran, profile), ([], None))

    def test_a_failing_slice_fails_the_lane_and_prints_its_output(self):
        # Sorted, the big package's tests are ExampleF TestA TestB TestC TestD TestE; slice 2 of 3 is TestB, TestE.
        result, _, profile = self.run_lane(["example/small", "example/big#2/3"], {"FAKE_FAIL": "TestB"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("example/big slice 2 of 3 (2 of 6 tests): exit=1", result.stdout)
        self.assertIn("FAIL: package lane", result.stdout)
        self.assertIsNone(profile)

    def test_a_missing_profile_fails_the_lane(self):
        result, _, profile = self.run_lane(["example/small"], {"FAKE_NO_PROFILE": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or non-atomic coverage", result.stdout)
        self.assertIsNone(profile)

    def test_a_malformed_slice_is_refused(self):
        for bad in ["example/big#2/2", "example/big#x/2", "example/big#1"]:
            with self.subTest(unit=bad), self.assertRaises(ValueError):
                units.parse_units([bad])

    def test_slices_partition_the_sorted_names(self):
        names = ["TestC", "TestA", "TestB", "TestE", "TestD"]
        parts = [units.slice_names(names, i, 3) for i in range(3)]
        self.assertEqual(sorted(sum(parts, [])), sorted(names))
        self.assertTrue(re.fullmatch(units.run_pattern(parts[0]), parts[0][0]))
        self.assertIsNone(re.fullmatch(units.run_pattern(["TestA"]), "TestAB"))


class ShardTests(unittest.TestCase):
    def test_sliced_work_is_spread_across_the_separate_execution_phase(self):
        weights = {"a": 11, "b": 22, "c": 7, "d": 7, "e": 7, "f": 8}
        owner, loads = shard.partition(weights, weights, 3, max_unit_seconds=10)
        counts = [sum(lane == i and "#" in unit for unit, lane in owner.items()) for i in range(3)]
        self.assertEqual(sorted(counts), [1, 2, 2])
        self.assertTrue(shard.covers_exactly(weights, owner))
        self.assertAlmostEqual(sum(loads), sum(weights.values()))
        reverse, _ = shard.partition(list(reversed(weights)), weights, 3, max_unit_seconds=10)
        self.assertEqual(owner, reverse)

    def test_zero_duration_packages_share_the_compilation_work(self):
        weights = {"suite": 1, **{f"library{i}": 0 for i in range(14)}}
        owner, loads = shard.partition(weights, weights, 3)
        self.assertEqual(sorted(list(owner.values()).count(i) for i in range(3)), [5, 5, 5])
        self.assertTrue(shard.covers_exactly(weights, owner))
        self.assertEqual(sum(loads), 1)

    def test_a_package_over_budget_becomes_slices_spread_over_shards(self):
        packages = ["p/big", "p/mid", "p/small", "p/new"]
        weights = {"p/big": 900.0, "p/mid": 300.0, "p/small": 10.0}
        owner, loads = shard.partition(packages, weights, 3, max_unit_seconds=360)
        self.assertEqual(sorted(u for u in owner if u.startswith("p/big")), ["p/big#0/3", "p/big#1/3", "p/big#2/3"])
        self.assertEqual(len({owner[u] for u in owner if u.startswith("p/big")}), 3)
        self.assertTrue(shard.covers_exactly(packages, owner))
        self.assertAlmostEqual(sum(loads), 900 + 300 + 10 + 300)  # p/new counts as the median (300)
        whole, _ = shard.partition(packages, weights, 3)
        self.assertNotIn("p/big#0/3", whole)

    def test_coverage_check_refuses_a_lost_or_doubled_slice(self):
        packages = ["p/big", "p/small"]
        self.assertTrue(shard.covers_exactly(packages, {"p/big#0/2": 0, "p/big#1/2": 1, "p/small": 0}))
        self.assertFalse(shard.covers_exactly(packages, {"p/big#0/2": 0, "p/small": 0}))
        self.assertFalse(shard.covers_exactly(packages, {"p/big#0/2": 0, "p/big#1/2": 1, "p/big": 0, "p/small": 0}))
        self.assertFalse(shard.covers_exactly(packages, {"p/big#0/2": 0, "p/big#1/3": 1, "p/small": 0}))
        self.assertFalse(shard.covers_exactly(packages, {"p/big": 0}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
