#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The named Go gate must fail when a real case disappears or skips."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from verify_go_passes import verify


def log(name="TestPolicy", end="pass"):
    return [{"Action": "run", "Test": name},
            {"Action": "output", "Test": name, "Output": "private fixture data"},
            {"Action": end, "Test": name}]


class NamedCases(unittest.TestCase):
    def test_all_selected(self):
        self.assertEqual(verify(["TestPolicy", "TestRenew"], log() + log("TestRenew") + [{"Action": "pass"}]),
                         ["TestPolicy", "TestRenew"])

    def test_incomplete_or_duplicate(self):
        for events in ([], log(), log()[1:], log() * 2 + log("TestRenew"), log() + log("TestRename")):
            with self.subTest(events=events), self.assertRaises(ValueError):
                verify(["TestPolicy", "TestRenew"], events + [{"Action": "pass"}])

    def test_failed_or_skipped_children_and_failed_package(self):
        for events in (log(end="skip"), log(end="fail"), log() + log("TestPolicy/approved", "skip"),
                       log() + log("TestPolicy/approved", "fail"), log() + [{"Action": "fail"}]):
            with self.subTest(events=events), self.assertRaises(ValueError) as caught:
                verify(["TestPolicy"], events + [{"Action": "pass"}])
            self.assertNotIn("private fixture data", str(caught.exception))
            self.assertNotIn("approved", str(caught.exception))

    def test_requires_each_declared_review_outcome(self):
        cases = ["TestPolicy"]
        children = ["TestPolicy/approve", "TestPolicy/disconnect"]
        start, output, end = log()

        def package(records):
            return [start, output, *records, end, {"Action": "pass"}]

        yes, lost = (log(child) for child in children)
        self.assertEqual(verify(cases, package(yes + lost), children), cases + children)
        for events in ([], yes, lost, yes + lost + lost, yes + lost[:-1],
                       yes + log(children[1], "skip"), yes + log(children[1], "fail")):
            with self.subTest(events=events), self.assertRaises(ValueError):
                verify(cases, package(events), children)
        for invalid in (["TestPolicy"], [children[0]] * 2, ["TestOther/approve"], ["TestPolicy/.*"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify(cases, package(yes + lost), invalid)

    def test_missing_package_or_invalid_selection(self):
        with self.assertRaises(ValueError):
            verify(["TestPolicy"], log())
        for names in ([], ["TestPolicy", "TestPolicy"], ["Test.*"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                verify(names, log() + [{"Action": "pass"}])



class StockClientLanes(unittest.TestCase):
    def test_registry_install_requires_every_client_in_ci(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/ci.yml").read_text()
        self.assertIn('TRSTCTL_REQUIRE_JAVA_SDK: "1"\n        run: make sdk-install-check', workflow)
        name = "TestServedSDKsInstallFromALocalRegistryA250"
        children = [name + "/" + client for client in ("go", "npm", "pypi", "maven")]
        start, output, end = log(name)
        with tempfile.TemporaryDirectory() as tmp:
            # Exercise the real recipe and verifier without a registry or compiler.
            work = Path(tmp)
            (work / "scripts/ci").mkdir(parents=True)
            for path in ("Makefile", "scripts/ci/verify_go_passes.py"):
                shutil.copyfile(root / path, work / path)
            (work / "npm").write_text('#!/bin/sh\n[ "$*" = "--prefix clients/sdk/typescript ci" ]\n')
            (work / "go").write_text(
                '#!/bin/sh\n[ "$TRSTCTL_SDK_REGISTRY_INSTALL" = 1 ] || exit 1\n'
                f'if [ "$*" = "test -count=1 -run {name} ./internal/server/" ]; then exit "$TEST_STATUS"; fi\n'
                f'[ "$*" = "test -count=1 -run ^{name}$ -json ./internal/server/" ] || exit 2\n'
                'cat events\nexit "$TEST_STATUS"\n')
            for tool in ("npm", "go"):
                (work / tool).chmod(0o700)

            def run(missing=None, status=0):
                events = [start, output]
                for child in children:
                    if child != missing:
                        events.extend(log(child))
                events.extend([end, {"Action": "pass"}])
                (work / "events").write_text("".join(json.dumps(e) + "\n" for e in events))
                env = dict(PATH=tmp + os.pathsep + os.environ["PATH"], TMPDIR=tmp,
                           TRSTCTL_REQUIRE_JAVA_SDK="1", TEST_STATUS=str(status))
                result = subprocess.run(["make", "sdk-install-check"], cwd=work, env=env,
                                        capture_output=True, text=True, timeout=15)
                self.assertNotIn("private fixture data", result.stdout + result.stderr)
                return result

            ok = run()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            for child in children:
                with self.subTest(missing=child):
                    result = run(missing=child)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(child, result.stderr)
            self.assertNotEqual(run(status=23).returncode, 0)

    def test_hosted_fixtures_require_their_additional_cases(self):
        ci = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text()
        for lane, case, fixture in (
            ("est-libest-conformance", "TestServedESTLibestAgainstServedTLSPolicy", "TRSTCTL_REQUIRE_LIBEST"),
            ("scep-client-conformance", "TestServedJamfDynamicChallengeStockSSCEPA155", "TRSTCTL_REQUIRE_SSCEP"),
            ("spire-e2e", "TestTwoSPIREServersVerifyEachOthersJWTSVIDsThroughTrstctl", "docker pull ghcr.io/spiffe/spire-server"),
        ):
            with self.subTest(lane=lane):
                body = re.split(r"(?m)^  [a-z0-9-]+:$", ci.split(f"\n  {lane}:\n", 1)[1], maxsplit=1)[0]
                command = (f"go test ./internal/server -run '^{case}$' -count=1 -json | "
                           f"python3 -I scripts/ci/verify_go_passes.py '{case}'")
                self.assertIn(fixture, body)
                self.assertIn("set -euo pipefail\n          " + command, body)
                self.assertLess(body.index(fixture), body.index(command))


if __name__ == "__main__":
    unittest.main()
