# Build the Core from source

The repository holds the Core and, under `ee/`, the commercial code. You can
build the Core without `ee/`. You need no license key, no account and no private
module. Do not use a source snapshot of the whole repository as a Core-only
copy: it holds `ee/` under its own license.

## What you need

- Go, at the version that `go.mod` names.
- Node.js 22 and npm, for the web console.
- Git, and internet access for the public Go and npm dependencies.

## Build

```bash
git clone https://github.com/ctlplne/trstctl.git
cd trstctl
rm -r ee
(cd web && npm ci && npm run build)
for program in trstctl trstctl-signer trstctl-agent trstctl-cli trstctl-operator; do
  CGO_ENABLED=0 go build -tags trstctl_core -trimpath -buildvcs=false -o "bin/$program" "./cmd/$program"
done
```

The console build writes into `internal/webui/dist`, and the control plane
embeds that folder. Build the console first: the folder in Git holds a console
build that includes screens of the commercial editions.

The tag `trstctl_core` leaves out the two files that connect the commercial code
(`cmd/trstctl/ee_attach.go` and `cmd/trstctl-signer/ee_attach.go`). Every
commercial feature then answers that it needs a license.

## Test

Tests build the programs themselves, so set the tag for every Go command:

```bash
export GOFLAGS=-tags=trstctl_core
go vet ./...
go test ./cmd/...
```

To repeat what continuous integration does, on a copy that has no `ee/`:

```bash
scripts/ci/core-from-source.py
```

It also checks that no commercial package, message or SQL is in the programs or
the console, and that there is no source map. Which features are commercial, and
where their code is, is on [what a license covers](paid-features.md).

Some paid screens have not moved out of the console yet. The script lists them
as `GAP`.
