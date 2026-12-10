# SPDX-License-Identifier: BUSL-1.1
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from windows_msi_removal import verify_removal


class RemovalProof(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.installed = Path(directory.name) / "agent.exe"
        self.service = "trstctl-agent"

    @patch("windows_msi_removal.subprocess.run")
    def test_requires_native_missing_service_and_file(self, run):
        run.return_value.returncode = 1060
        self.assertEqual(
            verify_removal("sc.exe", self.service, self.installed),
            {"serviceQueryExitCode": 1060, "installedExecutableRemoved": True},
        )
        run.assert_called_once_with(
            ["sc.exe", "query", self.service], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )
        self.installed.touch()
        with self.assertRaisesRegex(RuntimeError, "left .* behind"):
            verify_removal("sc.exe", self.service, self.installed)
        with patch.object(Path, "lstat", side_effect=PermissionError), self.assertRaises(PermissionError):
            verify_removal("sc.exe", self.service, self.installed)

    @patch("windows_msi_removal.subprocess.run")
    def test_uncertain_service_state_fails(self, run):
        for code in (0, 5, 1072, 1722):
            with self.subTest(code=code):
                run.return_value.returncode = code
                with self.assertRaises(RuntimeError):
                    verify_removal("sc.exe", self.service, self.installed)
        run.side_effect = subprocess.TimeoutExpired("sc.exe", 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            verify_removal("sc.exe", self.service, self.installed)


if __name__ == "__main__":
    unittest.main()
