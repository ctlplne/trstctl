#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Keep Core vet/test errors mandatory while reporting only classified speed misses."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock


SOURCE = Path(__file__).with_name("core-from-source.py")
SPEC = importlib.util.spec_from_file_location("core_source_policy_tested", SOURCE)
CORE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CORE)


class CoreChecksPolicy(unittest.TestCase):
    def test_vet_failure_stops_before_every_perf_test(self):
        with mock.patch.object(CORE, "run", side_effect=subprocess.CalledProcessError(1, ["go", "vet", "./..."])) as run, \
             mock.patch.object(CORE, "go_test") as test:
            with self.assertRaises(subprocess.CalledProcessError):
                CORE.checks_part(Path("."), CORE.Results())
        run.assert_called_once_with(Path("."), "go", "vet", "./...")
        test.assert_not_called()

    def test_complete_package_list_and_nonzero_test_remain_mandatory(self):
        packages = ["trstctl.com/trstctl/internal/perf", "trstctl.com/trstctl/scripts/perf/cmd/perfgate",
                    "trstctl.com/trstctl/scripts/perf/cmd/soakgate", "newly.discovered/perf/package"]
        for success in (False, True):
            results = CORE.Results()
            with mock.patch.object(CORE, "run") as run, \
                 mock.patch.object(CORE, "output", return_value="\n".join(packages)) as output, \
                 mock.patch.object(CORE, "go_test", return_value=success) as test:
                findings = CORE.checks_part(Path("."), results)
            run.assert_called_once_with(Path("."), "go", "vet", "./...")
            output.assert_called_once_with(Path("."), "go", "list", "./internal/perf", "./scripts/perf/cmd/...")
            test.assert_called_once_with(Path("."), results, "-p=1", *packages, speed_report_only=True)
            self.assertEqual(findings, [] if success else ["the live performance tests failed"])

    def test_only_explicit_perf_child_gets_report_policy(self):
        for requested in (False, True):
            process = mock.MagicMock()
            process.__enter__.return_value = process
            process.stdout, process.returncode = [], 0
            with mock.patch.dict(os.environ, {"GOFLAGS": "-mod=readonly", "TRSTCTL_PERF_REPORT_ONLY": "1"}, clear=True), \
                 mock.patch.object(CORE.subprocess, "Popen", return_value=process) as start:
                self.assertTrue(CORE.go_test(Path("."), CORE.Results(), "-p=1", "./internal/perf", speed_report_only=requested))
                expected = CORE.environment(True)
                expected["TRSTCTL_PERF_REPORT_ONLY"] = "1" if requested else "0"
            self.assertEqual(start.call_args.kwargs["env"], expected)
            self.assertIn("-tags=trstctl_core", expected["GOFLAGS"])
            self.assertEqual(start.call_args.args[0], ["go", "test", "-json", "-count=1", "-timeout", "40m", "-p=1", "./internal/perf"])

    def test_nonzero_native_go_result_is_never_report_only(self):
        process = mock.MagicMock()
        process.__enter__.return_value = process
        process.stdout, process.returncode = [], 1
        with mock.patch.object(CORE.subprocess, "Popen", return_value=process):
            self.assertFalse(CORE.go_test(Path("."), CORE.Results(), "./internal/perf", speed_report_only=True))

    def test_passing_informational_measurement_output_is_retained(self):
        result = CORE.Results()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result.add(json.dumps({"Action": "output", "Package": "p", "Test": "TestLive",
                                   "Output": "INFORMATIONAL speed SLO miss; strict receipt retained: {original data}\n"}))
            result.add(json.dumps({"Action": "pass", "Package": "p", "Test": "TestLive"}))
        self.assertIn("{original data}", output.getvalue())
        self.assertEqual(result.passed, 1)
        self.assertEqual(result.failed, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
