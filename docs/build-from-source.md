# Build the Core from source

The repository holds the Core and, under `ee/`, the commercial code. You can
build the Core without `ee/`. You need no license key, no account and no private
module. Do not use a source snapshot of the whole repository as a Core-only
copy: it holds `ee/` under its own license.

## What you need

To build the programs and the console:

- Linux or macOS.
- Go, at the version that `go.mod` names.
- Node.js 22 and npm, for the web console.
- Git, and internet access for the public Go and npm dependencies.

To run the tests you also need:

- Python 3, a C compiler, Helm, `jq` and the OpenSSH client.
- Docker, for the tests that run stock servers in containers. Without it some of
  those tests skip and some fail, and each says that it needs Docker.
- OpenSSL 3.5 or later as `openssl`, for the post-quantum interoperability
  tests. Where your system has an older one, build the pinned version, which
  takes Perl and Make:

  ```bash
  TRSTCTL_OPENSSL_INSTALL_DIR="$HOME/openssl-pqc" scripts/ci/install-openssl-pqc.sh
  export PATH="$HOME/openssl-pqc/bin:$PATH" OPENSSL_CONF=/dev/null
  ```

- A normal user account. PostgreSQL, which many tests start, refuses to run as
  `root`. The tests download it on the first run.
- On Ubuntu 23.10 and later, permission for user namespaces, which the tests of
  network confinement use:
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.

A test that needs something else, such as a stock client program or a lab,
skips and says what it needs.

## Time and disk

On six processor cores, building the console and the programs takes about 10
minutes, and all the tests take about four hours, half of it for
`internal/server`. Keep 25 GB of disk free: the Go build cache alone grows to
about 15 GB when you run the tests. The programs and the console alone need about 5 GB.

## Build

```bash
git clone https://github.com/ctlplne/trstctl.git
cd trstctl
rm -r ee
(cd web && npm ci && npm run build)
scripts/ci/web-source-digest.sh --write
for program in trstctl trstctl-signer trstctl-agent trstctl-cli trstctl-operator; do
  CGO_ENABLED=0 go build -tags trstctl_core -trimpath -buildvcs=false -o "bin/$program" "./cmd/$program"
done
```

The console build writes into `internal/webui/dist`, and the control plane
embeds that folder. Build the console first: the folder in Git holds a console
build that includes screens of the commercial editions. The second script notes
which source the console came from. A test compares the two, so that a program
never carries a console that is older than its source.

The tag `trstctl_core` leaves out the files that connect the commercial code.
Every commercial feature then answers that it needs a license.

## Test

Tests build the programs themselves, so set the tag for every Go command:

```bash
export GOFLAGS=-tags=trstctl_core
go vet ./...
go test -p 2 -timeout 4h $(go list ./... | grep -v -e /internal/perf -e /scripts/perf/)
go test -p 1 -timeout 1h ./internal/perf ./scripts/perf/cmd/...
(cd web && npm test && npm run check:core)
```

`-p 2` runs two packages at a time. Many packages start a database of their own,
and more of them at once can make a small machine run out of time. The last Go
command runs the performance tests by themselves: they measure time, so close
other heavy programs while they run. A check that reads the commercial code
skips and says so.

To repeat what continuous integration does, start from a checkout of the whole
repository and run:

```bash
scripts/ci/core-from-source.py
```

It makes a copy without `ee/`, builds and tests it, and checks that no
commercial package, message or SQL is in the programs or the console, and that
there is no source map. It also checks that a Core build and an official build
in one folder leave nothing behind for each other, and that every skipped test
either reads the commercial code or skips in the whole repository too. Which
features are commercial, and where their code is, is on
[what a license covers](paid-features.md).
