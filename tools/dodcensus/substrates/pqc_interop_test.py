#!/usr/bin/env python3
"""Regression checks for Workload API bundle verification."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from pqc_interop import bundle_pem, der_certificates, run, write


class SPIFFEBundleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.previous_conf = os.environ.get("OPENSSL_CONF")
        os.environ["OPENSSL_CONF"] = "/dev/null"
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.addCleanup(self.restore_conf)

    def restore_conf(self) -> None:
        if self.previous_conf is None:
            os.environ.pop("OPENSSL_CONF", None)
        else:
            os.environ["OPENSSL_CONF"] = self.previous_conf

    def certificate(self, name: str) -> tuple[Path, bytes]:
        path = self.root / f"{name}.pem"
        key = self.root / f"{name}.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
             "-subj", f"/CN={name}", "-days", "1", "-keyout", str(key), "-out", str(path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "OPENSSL_CONF": "/dev/null"},
        )
        return path, run(["openssl", "x509", "-in", str(path), "-outform", "DER"])

    def test_exact_bundle_verifies_its_certificate(self) -> None:
        certificate, bundle = self.certificate("tenant-a")
        anchor = self.root / "bundle.pem"
        write(anchor, bundle_pem(bundle, bundle, self.root, 0))
        self.assertIn(b"OK", run(["openssl", "verify", "-CAfile", str(anchor), str(certificate)]))

    def test_unrelated_bundle_is_rejected(self) -> None:
        certificate, _ = self.certificate("tenant-a")
        _, unrelated = self.certificate("tenant-b")
        anchor = self.root / "bundle.pem"
        write(anchor, bundle_pem(unrelated, unrelated, self.root, 0))
        with self.assertRaisesRegex(ValueError, "independent command failed"):
            run(["openssl", "verify", "-CAfile", str(anchor), str(certificate)])

    def test_concatenated_bundle_preserves_every_certificate(self) -> None:
        _, first = self.certificate("tenant-a")
        _, second = self.certificate("tenant-b")
        self.assertEqual(der_certificates(first + second), [first, second])
        with self.assertRaisesRegex(ValueError, "not concatenated DER"):
            der_certificates(first + b"extra")

    def test_svid_bundle_must_match_separately_fetched_trust_domain(self) -> None:
        _, trusted = self.certificate("tenant-a")
        _, unrelated = self.certificate("tenant-b")
        with self.assertRaisesRegex(ValueError, "differs from the trust-domain bundle"):
            bundle_pem(unrelated, trusted, self.root, 0)


if __name__ == "__main__":
    unittest.main()
