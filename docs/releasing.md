# Cut a release

This page is for the maintainers who tag a release. A tag `vX.Y.Z` starts
`.github/workflows/release.yml`. Its first job checks what only the repository
owner can set and fails within minutes when something is missing.

## Set these before the tag

| Name | Kind | Without it |
| --- | --- | --- |
| `TRSTCTL_LICENSE_KEYS_B64` | repository variable | The release stops: no license would verify. |
| `AGENT_RELEASE_PUBLIC_KEY_B64` | repository variable | The release stops: official agents would trust no publisher. |
| `AGENT_RELEASE_PRIVATE_KEY` | secret | The release stops: the agent builds cannot be signed. It must belong to the public key. |
| `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | secrets, both or neither | No Docker Hub mirror. |
| `DOCKERHUB_ORG` | repository variable | The mirror goes to `trstctl`. |
| `TERRAFORM_GPG_PRIVATE_KEY`, `TERRAFORM_GPG_PASSPHRASE` | secrets of the environment `terraform-registry-signing` | The Terraform Registry cannot take the provider. |
| `PYPI_API_TOKEN` | secret of the environment `pypi-publishing` | The Python SDK is not uploaded to PyPI. |
| `WINDOWS_CODESIGN_URL`, `WINDOWS_CODESIGN_AUDIENCE` | repository variables | No Windows agent downloads. |

[Official agent builds](install.md#official-agent-builds) shows how to make the
agent release key, and [plan and license](editions.md#where-the-trusted-vendor-key-comes-from)
where the license keys come from.

The first job cannot read a secret that lives in an environment, so it reports
those as not set. Check them in the repository settings.

Also set in GitHub:

- The environments `windows-code-signing`, `terraform-registry-signing` and
  `pypi-publishing`. An environment that asks for a reviewer holds the release
  until that person approves.
- The container packages `trstctl`, `trstctl-signer-hsm`,
  `trstctl-agent-pkcs11` and the chart must be public. The Compose check pulls
  `trstctl` without a login.

The first job also runs `go run ./tools/paidcode -release`, the check of the
installer that the guides pin, and the check of the release evidence. To run the
settings check on your own machine, export the values and run
`scripts/release/check-owner-settings.py vX.Y.Z`. It prints no value.

## Rehearse the tag

```sh
scripts/release/rehearse.sh vX.Y.Z
```

The rehearsal needs a checkout without uncommitted files, Docker, Go, Node.js 22,
Helm and GnuPG, and free ports 8443, 9443, 9444, 19443 and 19444. It builds what
the tag build builds, with keys that it throws away, serves the files as a
release page on this machine, and installs from that page: the one-line
installer, the archive, the deb and rpm packages in containers and Compose. It
publishes nothing and takes no token. A stand-in signs and checks the build
records. At its end it names, job by job, what only the real release can show.

## The table of all files

```sh
scripts/release/artifact-manifest.py <folder of release files> --out manifest.json
```

For each file it shows the version, platform, commit, digest, licenses, notices,
inventory, signature and build record. It fails on a file that it does not know,
on missing or incomplete license files, and on paid code where none belongs.
Run it in a checkout of the released commit. Opening the Windows installer needs
`msiextract` from the msitools package.

## The license in the files

`scripts/ci/license-release-rehearsal.sh` builds the archive and the control
plane package with a key of the run and takes them through every state of a
license. `scripts/ci/license-rehearsal.py --help` shows how to do the same with
finished files and images.
