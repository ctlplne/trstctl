# trstctl agent on Windows

The trstctl agent runs on Windows as a Service Control Manager service and
installs certificates into the Windows certificate store (CryptoAPI / CNG). This
directory holds the MSI installer definition; the agent binary itself is built
from `cmd/trstctl-agent`.

## Build, sign, and publish

```sh
make dist-windows
```

This cross-compiles `trstctl-agent.exe` for `windows/amd64`, copies the WiX
source, Authenticode-signs **both the binary and the MSI** when a code-signing
identity is provided, builds the MSI (when a WiX toolchain is present), and writes
a `SHA256SUMS` manifest into `dist/`.

- **Signing.** Set `WINDOWS_CODESIGN_URL` to the protected remote Authenticode
  signing service to sign the `.exe` and `.msi` with
  `scripts/ci/sign-windows-artifact-oidc.sh`; the target verifies each signature
  with `osslsigncode` after signing. Without a remote signer URL the artifacts are
  left unsigned (and the target says so). **Published release artifacts are
  signed:** the `agent-windows` job in `.github/workflows/release.yml` runs in the
  protected `windows-code-signing` environment, authenticates to that signer with
  GitHub OIDC, and publishes durable GitHub Release assets only after
  signing, Authenticode verification, and `sha256sum -c SHA256SUMS` pass. No code-signing PKCS#12 is decoded or written on the CI
  runner. When the signer is unavailable, the release builds and checks both
  files, publishes their build provenance, and omits the Windows agent downloads.
  The release notes record availability. The `windows / test + MSI` CI job
  exercises unsigned build artifacts on a native Windows runner.
- **MSI.** Run `make dist-windows` in a Windows Bash shell with Go, GNU Make,
  Python 3 and WiX v3's `candle.exe` and `light.exe` on `PATH`. Release builds
  package the exact executable built in that job and stamp the numeric tag
  version into the installer. Native CI uses the same compiler entry point for
  both packages in the install, upgrade and downgrade tests.
- **SHA-256.** `dist/SHA256SUMS` is the published checksum manifest
  (`sha256sum -c` compatible). The same manifest can be produced
  programmatically via `internal/dist.Checksums`.

CI exercises this on two jobs: `windows cross-build` (Linux,
`make windows-build`: `GOOS=windows go build ./... && go vet ./...`) for a fast
guard, and `windows / test + MSI` (a real `windows-latest` runner) which runs
the Windows agent tests — including a round-trip against the live per-user
certificate store — then installs an N-1 fixture MSI, validates automatic SCM
registration and restart recovery, performs stop/start, repair, major upgrade,
downgrade refusal, a resume simulation, and uninstall with the WiX Toolset. The
literal machine-reboot case remains a self-hosted release qualification because
GitHub-hosted jobs cannot reboot and resume the same ephemeral runner. The `agent-windows`
release job (`release.yml`) is the protected gate that signs and verifies the
Windows artifacts before publication.

If the installer job stalls, open its step list. Each named step grants the
worker permission to start one operation and waits for its receipt. The step
name survives loss of the runner. While the runner is online, its latest
`Installer checkpoint` notice can also show the last Windows Installer action
visible in the verbose log. The `windows-msi-lifecycle`
artifact, when uploaded, holds the stage log, the verbose Windows Installer logs
and the service checks that finished. A 15-minute watchdog records the last
stage before terminating a stalled test.
The job uploads both installer inputs and their SHA-256 manifest in
`trstctl-agent-windows` before starting the lifecycle.

## Install / uninstall

The MSI registers the service automatically (its `ServiceInstall` /
`ServiceControl` elements, generated from the same `winservice.Spec` the agent
uses). A production install must provide the first-boot enrollment settings:
the enrollment base URL, a one-time bootstrap token file, the CA bundle, the
agent-channel endpoint, and the TLS server name the control plane cert carries.

```powershell
# From an elevated shell. The state directory must belong to Administrators or
# Local System and be closed to everyone else.
New-Item -ItemType Directory -Force C:\ProgramData\trstctl | Out-Null
icacls C:\ProgramData\trstctl /setowner "*S-1-5-32-544" | Out-Null
icacls C:\ProgramData\trstctl /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
$token = (trstctl-cli agents enroll-token | ConvertFrom-Json).token
Set-Content -Path C:\ProgramData\trstctl\bootstrap-token.txt -Value $token -NoNewline

msiexec /i trstctl-agent.msi /qn `
  ENROLLURL=https://cp:8443 `
  SERVER=cp:9443 `
  SERVERNAME=cp `
  CABUNDLE=C:\ProgramData\trstctl\ca-bundle.pem `
  BOOTSTRAPTOKENFILE=C:\ProgramData\trstctl\bootstrap-token.txt
```

`ca-bundle.pem` holds two public certificates in one file: the HTTPS certificate of the
control plane at `ENROLLURL` and the CA of the agent channel. Create it on the control
plane host with `trstctl agent-trust-bundle > ca-bundle.pem` and copy it to the host. An
agent with only the HTTPS certificate enrolls and then fails every heartbeat with
"certificate signed by unknown authority".

When the service starts it makes the directory that holds `--key` private to
Local System and Administrators, and it stops with an error if another account
owns that directory: an owner can reopen a directory at any time, so a
directory an ordinary user created first cannot be made safe in place. Remove
it, or give it to Administrators as above, and start the service again. The
agent applies the same rule to every key and state file it reads on Windows:
the file must be owned by the service account, Local System or Administrators,
and no other account may be able to write to, delete from or re-permission the
directories above it.

The MSI preserves spaces in the configured CA bundle and bootstrap token file paths when it registers the service.
The installer remembers these settings under `HKLM\Software\trstctl\agent` (the
token file's path, never the token), because a repair (`msiexec /f`) takes no
properties from its command line: a repair or a later upgrade re-registers the
service with the same arguments, and a value given on an upgrade's command line
replaces the remembered one. Only a first install requires `ENROLLURL`, `SERVER` and
`SERVERNAME`.

The agent can also manage the service directly:

```bat
trstctl-agent.exe --service=install --enroll-url https://cp:8443 ^
    --bootstrap-token-file C:\ProgramData\trstctl\bootstrap-token.txt ^
    --ca-bundle C:\ProgramData\trstctl\ca-bundle.pem --server cp:9443 ^
    --server-name cp --name %COMPUTERNAME%
trstctl-agent.exe --service=uninstall
```

`--service=install` registers an auto-start `LocalSystem` service whose command
line reproduces the supplied flags with `--service=run`; the SCM then starts the
agent, which enrolls, maintains mutual TLS, and installs and rotates credentials.
If the agent exits with an error, SCM classifies that as a failed service and
restarts it after 30 seconds, then 60 seconds, then 5 minutes. A deliberate
operator stop remains a clean exit and does not trigger recovery. The agent
sets that restart policy on its own service each time the service starts, and
`--service=install` sets it at registration. The MSI sets only the error-exit
classification: Windows Installer applies restart actions without the start
right they need, which fails the install with error 1939.
The token file is single-use. After enrollment succeeds and the service persists
its certificate, rotate or delete the token file.

## Log and events

The service writes to `C:\ProgramData\trstctl\logs\agent.log` (10 MB, one older file) and,
for start, stop, failure and upgrades, to the Application event log under the source
`trstctl-agent`. The MSI and `--service=install` register the source; uninstalling removes it
and leaves the log. A service account that cannot write there logs to the folder `logs` beside its
identity key.

`--service=install` keeps every other flag that you give it, except secrets, which would be
readable in the service's command line.

## Certificate store destination

The agent installs certificates into a Windows system store — for example the
machine Personal store, `LocalMachine\MY` — associating the private key
non-exportable under the Microsoft Software Key Storage Provider (CNG). The
CryptoAPI/CNG backend (`internal/agent/destination/certstore`, build-tagged for
Windows) installs a cert-with-key by encoding a transient PKCS#12 in the crypto
boundary (`internal/crypto/pfx`) and importing it with `PFXImportCertStore`,
which persists and links the key. The `windows / test + MSI` CI job runs this
end-to-end against the per-user store on a real Windows runner; the
platform-neutral contract is also exercised on every platform by the in-process
`Memory` store.
