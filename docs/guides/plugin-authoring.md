# Authoring a plugin

trstctl loads CA integrations and deployment connectors as **WASM plugins** in an
in-process sandbox built on wazero/extism. A plugin runs in its own wazero runtime
with **no ambient syscalls**: the only
privileged operations it can perform are host functions gated by a
**capability** grant it cannot exceed at runtime. Every invocation is submitted
to a shared bounded pool, so a slow or flooded plugin can never starve the
platform.

This model is what lets you — or a third party — ship a CA or connector that the
operator can trust without auditing every line: the host enforces the boundary.

## Capabilities and grants

A plugin is loaded with a `Grant` that names exactly the capabilities it may use,
optionally constrained to a resource (for example, filesystem writes only under a
specific path prefix):

```go
grant := pluginhost.NewGrant(pluginhost.CapFSWrite, pluginhost.CapNetDial).
    WithPathPrefix(pluginhost.CapFSWrite, "/etc/ssl/trstctl")
```

At runtime the host checks each host-function call against the grant
(`grant.Allows(cap, resource)`); anything outside it is denied. Declare the
**least** set of capabilities your plugin needs — the grant is both the security
boundary and the contract you advertise to operators.

## Loading and invoking

The host loads your compiled `.wasm` under its grant and invokes exported
functions:

```go
host := pluginhost.New()
defer host.Close(ctx)

plugin, err := host.Load(ctx, wasmBytes, grant)
if err != nil {
    return err
}
_, err = host.Invoke(ctx, plugin, "deploy")
```

Each `Load` gets its own wazero runtime, and each `Invoke` runs on the host's
bounded worker pool, so concurrency and blast radius stay contained.

## Deploying to an appliance from a relay

A connector plugin running on a relay gets two more capabilities. With
`input.read` it reads its deploy's public inputs through `input_read`:
`certificate_pem`, `fingerprint`, `target` and `target_config`. With `net.http`
(constrained to the appliance's `host:port`) it asks the relay to make an HTTP
request through `cap_http`, a JSON request in and a JSON response out. Ask for
the target's credential by name (`"auth": "basic"`, `"bearer"` or `"header"`) and
for the private key by reference (`{"$input": "private_key_pem"}` in a `json`
body, or `"body_input"`): the relay adds them, sends the request, and removes
every redeemed value from the reply, so the plugin never holds the password or
the key. Export `test` to answer connector tests: it runs under a read-only grant,
with HTTP limited to `GET` and `HEAD`. Start from
`plugins/connectors/reference/reference-http-connector.wat`; the full contract is
in [Extensibility and plugins](../features/extensibility-plugins.md).

## A relay connector module, from the first line to a delivery

The standalone release archive carries an example in `connector-example/` (in the source
tree, `examples/connector-module/`):

| File | What it is |
| --- | --- |
| `main.go` | The source of a module that installs a certificate on a small HTTPS API. |
| `example-appliance.wasm` | That source, built. |
| `example-appliance.manifest.json` | Its manifest. |
| `manifest.schema.json` | Every field a manifest may have, as a JSON Schema. |
| `stand-in.py` | A target to deploy to while you write. |

### 1. Build

The host runs plain WebAssembly. It provides no WASI: no files, clocks, sockets,
random numbers or process exit. A module that imports
`wasi_snapshot_preview1` does not load, so Go's own `GOOS=wasip1` builds do not
work.

| Toolchain | Build |
| --- | --- |
| TinyGo | `tinygo build -o example-appliance.wasm -target=wasm-unknown -buildmode=c-shared -no-debug main.go` |
| Rust | `cargo build --release --target wasm32-unknown-unknown` with `crate-type = ["cdylib"]` |
| WebAssembly text or C without a libc | any `wasm32` output without imports other than the ones below |

The host calls `_initialize` (a reactor module) before an entry point, so a
TinyGo or Rust heap works. Each call gets fresh memory, at most 64 MiB, and at
most 30 seconds.

### 2. The calls between host and module

Every address and length is a 32-bit offset into the module's own memory. A
call is importable only when the grant has its capability; a module that imports
one without it does not load.

| Import (module `env`) | Arguments | Capability |
| --- | --- | --- |
| `input_read` | name, name length, buffer, buffer size, result length address | `input.read` |
| `cap_http` | request, request length, buffer, buffer size, result length address | `net.http` |
| `cap_read` | path, path length, buffer, buffer size, result length address | `fs.read` |
| `cap_write` | path, path length, data, data length | `fs.write` |
| `cap_dial` | `host:port`, length | `net.dial` |

Each returns `0` (done), `1` (not granted) or `2` (failed). The relay's delivery
report names the refused operation, its address and the reason.

The module exports the entry points its manifest lists as `actions`, each with no
arguments and one `i32` result: `0` is success, any other value fails the
delivery and is shown as the status. `readback` answers `0` (this certificate is
serving), `1` (another one is), `2` (nothing is installed) or `3` (installed but
not bound).

### 3. Sign and check

Set your target's `host:port` under `net.http` in the manifest, and the module's
SHA-256 in `module_sha256`. Then, with the shipped agent:

```sh
trstctl-agent module keygen --out .
trstctl-agent module sign --wasm example-appliance.wasm \
  --manifest example-appliance.manifest.json --key plugin-signing.key
trstctl-agent --check-connector-modules --connector-plugin-dir . \
  --connector-plugin-key plugin-signing.pub.pem \
  --connector-plugin-capability input.read,net.http \
  --connector-plugin-capability-prefix net.http=127.0.0.1:9443 \
  --connector-plugin-credential bearer
```

The check names the rule that a module breaks.

### 4. A target to deploy to

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
  -subj /CN=stand-in -addext subjectAltName=IP:127.0.0.1 \
  -keyout stand-in.key -out stand-in.pem
openssl rand -hex 16 > token
python3 stand-in.py --cert stand-in.pem --key stand-in.key --token-file token
```

### 5. Approve and run it on a relay

Run `trstctl-agent` with the same `--connector-plugin-*` options and
`--approve-connector-module example-appliance`, then start the relay with them.
Two things a relay module needs that the built-in connectors may not:

- **A private CA on the target.** The relay trusts the operating system's roots.
  For a target with a private CA, such as the stand-in, start the relay with
  `--relay-ca-bundle stand-in.pem`.
- **A key made by the control plane.** A module cannot make a key on the target,
  and the relay only splices the delivered key into the module's request. So
  turn control-plane key generation on for the organization before you deploy
  with a module. A host agent with a built-in connector keeps the key on the host
  instead.

Store the token as a secret, create a destination with the connector
`example-appliance` and the configuration
`{"endpoint": "https://127.0.0.1:9443", "certificate_name": "shop", "token_ref": "secret://connectors/example/token"}`,
and bind a certificate to it.

## Conformance

Run the host's **conformance suite** in an explicit author-test build. It checks
exports and execution under the supplied grant. It executes unverified guest
start and run code, so use disposable resources. Passing checks does not establish
publisher trust or prove the plugin's future behavior.

From the repository root, run the host checks with:

```bash
go test -tags=trstctl_conformance ./internal/pluginhost/...
```

Compile an author-side Go harness that calls these methods with
`go run -tags=trstctl_conformance ./path/to/harness`. For a plugin with no privileged
imports:

```go
report := host.Conformance(ctx, wasmBytes)
if !report.OK() {
    log.Fatalf("plugin failed conformance: %+v", report)
}
```

Use `ConformanceUnderGrant(ctx, wasmBytes, grant)` for a plugin that imports
capability functions. Constrain that grant to the test target. Publish the result
alongside your plugin so downstream users can self-validate.

Normal and `trstctl_core` production builds have no exported `Load`, `Conformance`
or `ConformanceUnderGrant` methods; calls fail to compile. Keep the conformance
tag out of production builds. Production admission uses `LoadVerified` or
`LoadVerifiedWithProvenance`, which check the release signature before guest start
code executes.

## Signing and trusted keys

The served control plane refuses unsigned plugins. A plugin directory entry is
admitted only when the `.wasm` file has a sibling detached Ed25519 signature and
the operator configured the matching public key in `plugins.trusted_key_files`
or `TRSTCTL_PLUGINS_TRUSTED_KEY_FILES`.

Generate a release key, publish the public half, and keep the private key in your
release system:

```bash
openssl genpkey -algorithm Ed25519 -out plugin-signing.key
openssl pkey -in plugin-signing.key -pubout -out plugin-signing.pub.pem
```

A signature does not cover the bare module bytes. You sign a short statement that
names the module's role (`connector`, `ca` or `dns`), its name, its version and its
SHA-256, so a signature cannot be replayed under another name, role or version, and
a module signature is never accepted as a manifest signature. The statement is five
lines of text; `go run ./tools/pluginstatement` writes it, or you can write it by
hand:

```bash
SHA=$(sha256sum dist/example-connector.wasm | cut -d' ' -f1)
printf 'trstctl-plugin-module-v1\nkind=connector\nname=example-connector\nversion=1.0.0\nmodule_sha256=%s\n' "$SHA" \
  > dist/example-connector.statement
openssl pkeyutl -sign -rawin \
  -inkey plugin-signing.key \
  -in dist/example-connector.statement \
  -out dist/example-connector.wasm.sig
echo 1.0.0 > dist/example-connector.wasm.version
sha256sum dist/example-connector.wasm
```

The name is the `.wasm` filename without the extension (lower-case letters, digits,
`_` and `-`), and the version is `MAJOR.MINOR.PATCH`. The `.wasm.version` file only
tells the control plane which version to check; the signature is what makes it true,
so a wrong version file fails verification. A signature over bare module bytes (the
format before this change) is refused, with no fallback: sign again with the statement.

A connector module for a relay also ships `<name>.manifest.json` and its `.sig`. The
manifest signature covers a different statement, with the context
`trstctl-plugin-manifest-v1`, the same kind, name, version and `module_sha256`
lines, and a final `manifest_sha256=<SHA-256 of the manifest file>` line
(`go run ./tools/pluginstatement -manifest <file>` writes it). The version is the
manifest's `version`.

The control plane also keeps a high-water mark: set `plugins.high_water_file` (or
`TRSTCTL_PLUGINS_HIGH_WATER_FILE`) to a file you own, outside the plugin
directories. It records the newest version and digest admitted for each role and
name. A validly signed older version (a rollback), or a different build at an
admitted version, is refused at startup. To go back on purpose, edit or remove that
entry yourself.

Operators place CA modules in `plugins.ca_dir`, connector modules in
`plugins.connector_dir`, and DNS-provider modules in `plugins.dns_dir` (the older
`plugins.dir` key is still accepted as a connector-plugin directory). Point
`plugins.trusted_key_files` at
`plugin-signing.pub.pem`, and set `plugins.pinned_digests` or
`TRSTCTL_PLUGINS_PINNED_DIGESTS` to the lower-case SHA-256 digest for an
exact-artifact allowlist. An unsigned module, a signature from the wrong key, a
byte-tampered module, or a signed module outside the pinned digest list fails
closed before the WASM runtime is created.
For a CA module, add `[plugins.ca_bindings."module-name"]` to the operator's
config with one `tenant_id`, the exact managed `authority_id`, and a nonempty
`dns_suffixes` list. The module name
is its `.wasm` filename without the extension. Its `issue()` function authorizes
the operation; the isolated signer holds that authority's key and signs only CSR DNS names
inside that deployment-owned tenant namespace.

DNS provider plugins must export `run()`, `present_txt()`, and `cleanup_txt()`.
The served ACME DNS-01 path rejects a signed module that lacks those entrypoints,
lists admitted providers in `GET /api/v1/acme/dns-01/providers`, and invokes
`present_txt()` / `cleanup_txt()` from the outbox worker when a tenant provider
config selects the plugin.

Use these environment variables when running the binary without a config file:

```bash
TRSTCTL_PLUGINS_ENABLED=true
TRSTCTL_PLUGINS_CA_DIR=/etc/trstctl/plugins/ca
TRSTCTL_PLUGINS_CONNECTOR_DIR=/etc/trstctl/plugins/connectors
TRSTCTL_PLUGINS_DNS_DIR=/etc/trstctl/plugins/dns
TRSTCTL_PLUGINS_TRUSTED_KEY_FILES=/etc/trstctl/plugin-signing.pub.pem
TRSTCTL_PLUGINS_HIGH_WATER_FILE=/var/lib/trstctl/plugin-high-water.json
```

## Plugins vs. in-tree connectors

If you are deploying to a *target* (a server or cloud API), you usually want a
**connector** rather than a raw WASM plugin — the connector SDK gives you the
same capability/grant model with a much smaller surface. See
[Authoring a connector](connector-authoring.md). Reach for a WASM plugin when you
need to ship an integration as a sandboxed, independently distributed artifact.
