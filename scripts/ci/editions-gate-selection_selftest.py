#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run the stock editions test recipe with controlled selection and Go commands."""

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


MAKEFILE = Path(__file__).resolve().parents[2] / "Makefile"
MAKE = shutil.which("make")
XARGS = shutil.which("xargs")
PACKAGES = ["./cmd/trstctl", "./cmd/trstctl-signer"]
EMPTY_ERROR = "FAIL: no tracked Go file carries a trstctl_core build constraint; the editions gate tests nothing"
SELECTION_ERROR = "FAIL: editions package selection failed"

# Selector/Go/Git fixtures record their actual arguments before returning.
# The default-selector cases use real grep/xargs/dirname/sort/sed on owned files.
# No fixture starts real Go, Git, a compiler or a server.
FIXTURE = r'''
import json, os, sys
from pathlib import Path
kind = sys.argv[1]
record = dict(kind=kind, args=sys.argv[2:], cwd=str(Path.cwd()), goflags=os.environ.get("GOFLAGS"))
with open(os.environ["EDITIONS_SELECTION_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\n")
if kind == "selector":
    sys.stdout.write(os.environ["EDITIONS_SELECTION_OUTPUT"])
    raise SystemExit(int(os.environ["EDITIONS_SELECTION_STATUS"]))
if kind == "git":
    if sys.argv[2:] != ["ls-files", "-z", "*.go"]:
        raise SystemExit("unexpected Git command")
    for name in json.loads(os.environ["EDITIONS_TRACKED_FILES"]):
        sys.stdout.buffer.write(name.encode() + b"\0")
    raise SystemExit(int(os.environ["EDITIONS_GIT_STATUS"]))
if kind == "go" and sys.argv[2:3] == ["test"]:
    raise SystemExit(int(os.environ["EDITIONS_TEST_STATUS"]))
if kind == "go" and sys.argv[2:3] == ["vet"]:
    raise SystemExit(int(os.environ["EDITIONS_VET_STATUS"]))
raise SystemExit("unexpected command in the controlled editions recipe")
'''


def make_command(words):
    # Make expands dollars before its shell parses the command's quoting.
    return shlex.join(words).replace("$", "$$")


class EditionsSelection(unittest.TestCase):
    def run_gate(self, output=None, selector_status=0, test_status=0, vet_status=0,
                 files=None, tracked=None, git_status=0):
        self.assertIsNotNone(MAKE, "stock Make is required; this control must not skip")
        with tempfile.TemporaryDirectory(prefix="editions-selection-") as raw:
            directory = Path(raw).resolve()
            fixture = directory / "commands.py"
            fixture.write_text(FIXTURE, encoding="utf-8")
            log = directory / "calls.jsonl"
            environment = dict(os.environ)
            # The inner Make must execute exactly this target even when its
            # parent is another Make or exports optional makefiles or flags.
            for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKELEVEL", "MAKEFILES", "GNUMAKEFLAGS"):
                environment.pop(name, None)
            environment.update(
                GIT_OPTIONAL_LOCKS="0",
                PYTHONDONTWRITEBYTECODE="1",
                LC_ALL="C",
                GOFLAGS="-mod=readonly",
                EDITIONS_SELECTION_LOG=str(log),
                EDITIONS_SELECTION_OUTPUT="\n".join(PACKAGES) + "\n" if output is None else output,
                EDITIONS_SELECTION_STATUS=str(selector_status),
                EDITIONS_TEST_STATUS=str(test_status),
                EDITIONS_VET_STATUS=str(vet_status),
            )
            command = [
                MAKE, "--no-print-directory", "-s", "-rR", "-f", str(MAKEFILE),
                "editions-gate-tests",
                "GO=" + make_command([sys.executable, str(fixture), "go"]),
                # The stock Makefile's shell-valued metadata/tool defaults are
                # recursive. Pin all of them so parsing/expansion cannot query
                # this fixture's directory or invoke the real Go/Git commands.
                "VERSION=selection-selftest", "COMMIT=selection-selftest", "DATE=selection-selftest",
                "FEATURE_PARITY_CANDIDATE=selection-selftest", "GO_ENV_GOBIN=", "GO_ENV_GOPATH=",
                "GO_TOOL_BIN=/unused-selection-selftest", "AGENT_PKCS11_BUILD_IMAGE=unused-selection-selftest",
            ]
            if files is None:
                command.append("EDITIONS_TAGGED_PACKAGES=" + make_command([sys.executable, str(fixture), "selector"]))
            else:
                self.assertIsNotNone(XARGS, "stock xargs is required; this control must not skip")
                for name, text in files.items():
                    path = directory / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                bindir = directory / "bin"
                bindir.mkdir()
                fake_git = bindir / "git"
                fake_git.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, str(fixture), "git"]) + ' "$@"\n',
                                    encoding="utf-8")
                # Force actual stock xargs into one-file batches, so a mixed
                # matching/no-match input cannot pass by sharing one grep call.
                batched_xargs = bindir / "xargs"
                batched_xargs.write_text("#!/bin/sh\nexec " + shlex.quote(XARGS) + ' -n 1 "$@"\n',
                                         encoding="utf-8")
                fake_git.chmod(0o700)
                batched_xargs.chmod(0o700)
                environment.update(
                    PATH=str(bindir) + os.pathsep + environment.get("PATH", ""),
                    EDITIONS_TRACKED_FILES=json.dumps(list(files) if tracked is None else tracked),
                    EDITIONS_GIT_STATUS=str(git_status),
                )
            result = subprocess.run(command, cwd=directory, env=environment, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=10, check=False)
            calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
            for call in calls:
                self.assertEqual(call["cwd"], str(directory))
            return result, calls

    def expected_calls(self, go_commands, default_selector=False):
        source = dict(kind="git", args=["ls-files", "-z", "*.go"], goflags="-mod=readonly") if default_selector else \
                 dict(kind="selector", args=[], goflags="-mod=readonly")
        return [source] + [
            dict(kind="go", args=words, goflags=flags) for words, flags in go_commands
        ]

    def assert_calls(self, calls, go_commands, default_selector=False):
        self.assertEqual([{key: value for key, value in call.items() if key != "cwd"} for call in calls],
                         self.expected_calls(go_commands, default_selector))

    def test_nonempty_success_keeps_exact_test_and_vet_invocations(self):
        result, calls = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_calls(calls, [
            (["test", "-tags", "trstctl_core", "-count=1", *PACKAGES], "-mod=readonly -timeout=60m"),
            (["vet", "-tags", "trstctl_core", "./..."], "-mod=readonly"),
        ])

    def test_empty_success_keeps_existing_empty_selection_guard(self):
        result, calls = self.run_gate(output="")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(EMPTY_ERROR, result.stdout)
        self.assertNotIn(SELECTION_ERROR, result.stderr)
        self.assert_calls(calls, [])

    def test_selector_failure_without_output_stops_before_go(self):
        result, calls = self.run_gate(output="", selector_status=31)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(SELECTION_ERROR, result.stderr)
        self.assertNotIn(EMPTY_ERROR, result.stdout)
        self.assert_calls(calls, [])

    def test_selector_failure_with_partial_output_stops_before_go(self):
        result, calls = self.run_gate(output=PACKAGES[0] + "\n", selector_status=31)
        self.assertNotEqual(result.returncode, 0,
                            "failed selector was accepted; calls=" + repr(calls) +
                            "; stdout=" + result.stdout + "; stderr=" + result.stderr)
        self.assertIn(SELECTION_ERROR, result.stderr)
        self.assertNotIn(EMPTY_ERROR, result.stdout)
        self.assert_calls(calls, [])

    def test_test_failure_stops_before_vet(self):
        result, calls = self.run_gate(test_status=47)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Error 47", result.stderr)
        self.assert_calls(calls, [
            (["test", "-tags", "trstctl_core", "-count=1", *PACKAGES], "-mod=readonly -timeout=60m"),
        ])

    def test_vet_failure_propagates(self):
        result, calls = self.run_gate(vet_status=53)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Error 53", result.stderr)
        self.assert_calls(calls, [
            (["test", "-tags", "trstctl_core", "-count=1", *PACKAGES], "-mod=readonly -timeout=60m"),
            (["vet", "-tags", "trstctl_core", "./..."], "-mod=readonly"),
        ])

    def test_default_selector_keeps_sorted_packages_across_mixed_batches(self):
        files = {
            "ordinary/plain.go": "package ordinary\n",
            "cmd/zeta/core.go": "//go:build trstctl_core\npackage zeta\n",
            "cmd/zeta/other.go": "//go:build !trstctl_core\npackage zeta\n",
            "internal/alpha/core.go": "//go:build trstctl_core\npackage alpha\n",
            "internal/example/testdata/core.go": "//go:build trstctl_core\npackage fixture\n",
        }
        result, calls = self.run_gate(files=files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_calls(calls, [
            (["test", "-tags", "trstctl_core", "-count=1", "./cmd/zeta", "./internal/alpha"],
             "-mod=readonly -timeout=60m"),
            (["vet", "-tags", "trstctl_core", "./..."], "-mod=readonly"),
        ], default_selector=True)

    def test_default_selector_no_matches_keeps_empty_selection_guard(self):
        result, calls = self.run_gate(files={"ordinary/plain.go": "package ordinary\n"})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(EMPTY_ERROR, result.stdout)
        self.assertNotIn(SELECTION_ERROR, result.stderr)
        self.assert_calls(calls, [], default_selector=True)

    def test_default_selector_only_testdata_keeps_empty_selection_guard(self):
        result, calls = self.run_gate(files={
            "ordinary/testdata/core.go": "//go:build trstctl_core\npackage fixture\n",
        })
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(EMPTY_ERROR, result.stdout)
        self.assertNotIn(SELECTION_ERROR, result.stderr)
        self.assert_calls(calls, [], default_selector=True)

    def test_default_selector_missing_file_rejects_partial_output(self):
        result, calls = self.run_gate(files={
            "cmd/zeta/core.go": "//go:build trstctl_core\npackage zeta\n",
        }, tracked=["cmd/zeta/core.go", "missing.go"])
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(SELECTION_ERROR, result.stderr)
        self.assert_calls(calls, [], default_selector=True)

    def test_default_selector_git_failure_rejects_partial_output(self):
        result, calls = self.run_gate(files={
            "cmd/zeta/core.go": "//go:build trstctl_core\npackage zeta\n",
        }, git_status=29)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(SELECTION_ERROR, result.stderr)
        self.assert_calls(calls, [], default_selector=True)


def main():
    global MAKEFILE, MAKE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--makefile", type=Path, default=MAKEFILE)
    parser.add_argument("--make", default=MAKE)
    args, remaining = parser.parse_known_args()
    MAKEFILE, MAKE = args.makefile.resolve(strict=True), args.make
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)


if __name__ == "__main__":
    main()
