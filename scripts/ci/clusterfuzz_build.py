# SPDX-License-Identifier: BUSL-1.1
"""Upload a finished build archive while the upstream action validates its binaries."""
import logging
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def run_build(build, store_type, tar_directory, publish):
    uploads = []
    attempts = 0
    with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(max_workers=1) as worker:
        def upload_build(store, revision, output):
            nonlocal attempts
            attempts += 1
            name = store._get_artifact_name(store.BUILD_PREFIX + revision)
            if Path(name).name != name or attempts != 1:
                raise ValueError("expected one build artifact with a plain file name")
            archive = Path(directory) / (name + ".tar")
            # The validator moves the binaries to another directory. Finish
            # reading them before allowing it to proceed.
            tar_directory(output, str(archive))
            uploads.append(worker.submit(publish, name, archive))
            logging.info("Sealed %s for upload", archive.name)

        original = store_type.upload_build
        store_type.upload_build = upload_build
        try:
            status = build()
        finally:
            store_type.upload_build = original
        for upload in uploads:
            upload.result()
        # The upstream deployment adapter logs and swallows packaging errors.
        if status == 0 and (attempts != 1 or not uploads):
            raise RuntimeError("the build completed without a sealed build archive")
        return status


def publish_archive(name, archive):
    uploader = Path(__file__).with_name("clusterfuzz_build_upload.cjs")
    subprocess.run(["node", str(uploader), name, str(archive)], check=True)


def main():
    sys.path.insert(0, "/opt/oss-fuzz/infra/cifuzz")
    import build_fuzzers_entrypoint
    from filestore.github_actions import GithubActionsFilestore, tar_directory

    return run_build(build_fuzzers_entrypoint.main, GithubActionsFilestore, tar_directory, publish_archive)


if __name__ == "__main__":
    sys.exit(main())
