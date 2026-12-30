# Supported releases

This page says which versions get fixes, what is tested, how a security fix reaches you and how to
rehearse a restore. It keeps four things apart:

| Word | Meaning |
| --- | --- |
| Offered | Everybody gets it, with or without a license. |
| Contracted | Only a support contract gives it. |
| Evidenced | A test in the repository proves it. |
| Unavailable | Nobody gets it. |

The **System health** page and `trstctl-cli support enterprise` use the same words for your installation.

This page promises no response time, no recovery time and no certification. trstctl is alpha
software before version 1.0.

## Which versions get fixes

| Version | Fixes | How long |
| --- | --- | --- |
| The newest published release | Offered | Until the next release is published. |
| The `dev` branch | Development and verification of fixes | During development. Use a published release for installation. |
| The `main` branch | Receives tested revisions from `dev` for release | At promotion. Use the release tag to identify what shipped. |
| Every older release | Unavailable | Move to the newest release to get a fix. |

A fix comes as a new release. There are no maintenance branches and no long-term releases, and a
license does not add them. Fixes, backups, restores and self-service recovery are free.

A contract can give contacts, response and update targets, deployment and migration reviews,
assisted disaster recovery and continuity exercises. The contract states the times; the product
and the license state none. The list of what a contract can name needs an Enterprise license
(`ha_support`).

## What is tested

"Every change" means the checks that run on each change to the repository. A platform that is not
listed may work, but nothing proves it.

| What | Tested | Evidence |
| --- | --- | --- |
| Linux on amd64 and arm64 | Release archives and Linux packages, every change | `scripts/ci/os-package-check.sh` |
| Debian, Ubuntu, AlmaLinux and Fedora | Install, upgrade and removal of the packages | `scripts/ci/linux-package-lifecycle.sh`, which pins each image |
| macOS on Apple silicon | Release archives, every change | the `darwin_arm64` check in `.github/workflows/ci.yml` |
| macOS on Intel | The archive is verified when a release is built | `scripts/release/intel-macos-verifier.py` |
| Windows | The agent and its installer, and the command line. The control plane is not offered for Windows. | the `windows` checks |
| PostgreSQL 16 | 16.16 in the one-program installation and the evaluation Compose stack | `deploy/supply-chain/embedded-postgres.json`, `deploy/docker/Dockerfile.postgres` |
| NATS 2.15.1 | Embedded, and built for Compose from the same source | `go.mod`, `deploy/docker/Dockerfile.nats` |
| Kubernetes | One version, the default of kind 0.31.0. Backup jobs need Kubernetes 1.29 or later. | the `kubernetes / kind e2e` check |
| Browsers | Chrome, Edge and Brave, Firefox, Safari | [Browser support](browser-support.md) |

Unavailable: other major versions of PostgreSQL, a list of supported Kubernetes versions, and a
validated configuration for a particular company or regulator. Hardware security modules and cloud
key services are proven against stand-ins unless [current limitations](limitations.md) says
otherwise. A FIPS build artifact is not a certification of the product.

## How a security fix reaches you

1. You report the problem [privately](security/reporting.md).
2. We test the fix on `dev`, promote it to `main` and publish a new release. [Vulnerability
   management](security/vulnerability-management.md) says how severity sets the order.
3. The release carries signed downloads and images, a software inventory and its notes. For a
   security fix a GitHub advisory names the versions concerned.
4. You upgrade. Nothing updates itself and trstctl does not contact the vendor, so watch the
   releases of the repository.

Upgrade with the runbook for your installation: [one program](runbooks/upgrade-standalone.md),
[Compose](runbooks/compose-upgrade.md), [Linux packages](runbooks/upgrade-packages.md),
[hosts](runbooks/upgrade-hosts.md) or [Kubernetes](runbooks/upgrade-rollback.md). Each says how to
go back. An [agent rollout](runbooks/fleet-rollout.md) takes the agents to the new version.

## Rehearse a restore

A backup counts only when you have restored it. Do this before you need it, and again after an
upgrade:

1. Take a full backup and keep its key apart from it.
2. Restore it as a [rehearsal copy](disaster-recovery.md#rehearse-on-a-copy), which contacts
   nothing and changes nothing.
3. Compare certificates, owners, people and settings with the original.
4. For a production installation, follow the [disaster recovery
   drill](runbooks/disaster-recovery-drill.md) and keep its record.

Evidenced: every change restores a full backup into an empty installation and issues a certificate
there, and a damaged backup is refused (`scripts/ci/restore-rehearsal.sh`). That is not proof that
your backup and your hosts work: your own rehearsal is.

## Related

- [Install, renew and move a license](license-lifecycle.md)
- [Plan and license](editions.md)
- [Current limitations](limitations.md)
