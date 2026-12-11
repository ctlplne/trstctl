# SPDX-License-Identifier: BUSL-1.1
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

from clusterfuzz_build import run_build


class Store:
    BUILD_PREFIX = "build-"

    def _get_artifact_name(self, name):
        return "cifuzz-" + name

    def upload_build(self, revision, output):
        raise AssertionError("test build used the original uploader")


def make_tar(output, archive):
    with tarfile.open(archive, "w") as tar:
        tar.add(output, arcname=".")


class BuildUploadTest(unittest.TestCase):
    def test_validator_can_move_every_binary_after_the_archive_is_sealed(self):
        with tempfile.TemporaryDirectory() as path:
            output = Path(path) / "out"
            output.mkdir()
            binary = output / "target"
            binary.write_bytes(b"compiled program")
            binary.chmod(0o755)
            ready, moved = threading.Event(), threading.Event()
            archives = []

            def publish(name, archive):
                archives.append(archive)
                ready.set()
                self.assertTrue(moved.wait(5))
                self.assertEqual(name, "cifuzz-build-address-revision")
                self.assertEqual(archive.name, name + ".tar")
                with tarfile.open(archive) as tar:
                    entry = tar.getmember("./target")
                    self.assertEqual(entry.mode & 0o777, 0o755)
                    self.assertEqual(tar.extractfile(entry).read(), b"compiled program")

            def validate():
                Store().upload_build("address-revision", output)
                self.assertTrue(ready.wait(5))
                output.rename(output.with_name("native-check"))
                moved.set()
                return 0

            self.assertEqual(run_build(validate, Store, make_tar, publish), 0)
            self.assertEqual(len(archives), 1)
            self.assertFalse(archives[0].exists())

    def test_validation_and_upload_failures_reach_the_caller(self):
        def validate():
            Store().upload_build("address-revision", ".")
            return 13

        def write_archive(_, archive):
            Path(archive).write_bytes(b"tar bytes")

        def fail_upload(*_):
            raise OSError("transfer failed")

        self.assertEqual(run_build(validate, Store, write_archive, lambda *_: None), 13)
        with self.assertRaisesRegex(OSError, "transfer failed"):
            run_build(validate, Store, write_archive, fail_upload)

    def test_swallowed_packaging_failure_fails_the_build(self):
        def swallowed_error():
            try:
                Store().upload_build("address-revision", ".")
            except OSError:
                pass
            return 0

        def fail_tar(*_):
            raise OSError("no space")

        with self.assertRaisesRegex(RuntimeError, "without a sealed build archive"):
            run_build(swallowed_error, Store, fail_tar, lambda *_: self.fail("unsealed upload"))

    def test_artifact_sdk_receipt_and_upload_options(self):
        script = Path(__file__).with_name("clusterfuzz_build_upload.cjs")
        subprocess.run(["node", "-e", """
          const assert = require("node:assert/strict");
          const {uploadBuild} = require(process.argv[1]);
          (async () => {
            const send = async (name, files, dir, options) => {
              assert.equal(name, "build");
              assert.deepEqual(files, ["/tmp/build.tar"]);
              assert.equal(dir, "/tmp");
              assert.equal(options.compressionLevel, 1);
              return {id: 17, size: 400};
            };
            assert.equal(await uploadBuild({uploadArtifact: send}, "build", "/tmp/build.tar"), 17);
            for (const receipt of [{}, {id: 17, size: 0}, {size: 400}]) {
              await assert.rejects(uploadBuild({uploadArtifact: async () => receipt},
                "build", "/tmp/build.tar"), /artifact ID or uploaded bytes/);
            }
          })().catch(e => { console.error(e); process.exitCode = 1; });
        """, str(script.resolve())], check=True)


if __name__ == "__main__":
    unittest.main()
