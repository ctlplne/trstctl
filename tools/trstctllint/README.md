# trstctllint — the architecture linter

`trstctllint` is a custom [`go/analysis`](https://pkg.go.dev/golang.org/x/tools/go/analysis)
multichecker that enforces trstctl's architectural non-negotiables in CI. A pull
request cannot merge while any rule is violated.

## Rules

| Analyzer | Enforces | Summary |
|----------|----------|---------|
| `cryptoboundary` | **AN-3** | `crypto` / `crypto/*` may be imported only inside `internal/crypto` (and its subpackages). Every other package routes crypto through that boundary. |
| `tenantfilter` | **AN-1** | SQL data-manipulation queries (`SELECT`/`INSERT`/`UPDATE`/`DELETE`) in repository packages must **filter** on `tenant_id` — it must sit in a `WHERE` / `JOIN..ON` / `INSERT`-column / `ON CONFLICT` predicate, not merely appear in the text (comments and the `SELECT` list are stripped/ignored). |
| `keymaterial` | **AN-8** | In packages handling key material, fields/params/results must not be **string-backed** — bare `string`, named string types, `[]string`, `map[K]string`, arrays, and pointers to any of those are all flagged (use `[]byte`). |
| `idempotency` | **AN-5** | Served mutation handlers (either `//trstctl:mutation` or HTTP `route{mutation: true, handler: ...}`) must thread an idempotency key into a **real dedupe sink** (`orchestrator.Idempotency.Do` or a key-accepting forwarder such as `API.mutate`) — not merely name it, log it, or accept an unused parameter. |
| `eventsource` | **AN-2** | A served mutation handler (either `//trstctl:mutation` or HTTP `route{mutation: true, handler: ...}`) must not write the relational read model directly — neither via a `store.Store` `Create`/`Update`/`Delete`/`Upsert`/`Set` method or projected responder mutator (`RecordIssuedCert`, `RevokeIssuedCert`, `InsertCRL`) NOR via raw `INSERT`/`UPDATE`/`DELETE` SQL targeting any table in `internal/store.ReadModelTables`; it must emit a domain event and let a projection build the read model (SPINE-010 closed the raw-SQL evasion). `SELECT` reads are allowed. |
| `cryptoagility` | **PQC-00** | Crypto and signer packages must keep crypto-agility as compile-time Go interfaces plus dependency injection behind `internal/crypto`: no Go `plugin` imports, no `internal/policy` imports into crypto/signer code, and no runtime-mutable provider/engine/backend registries or `RegisterCryptoSuite`-style functions. |
| `netexec` | **SEC-005** | New outbound HTTP and process-exec surfaces must use SSRF-safe clients or reviewed validated-argv paths: ambient `http.DefaultClient`, ambient `http.Client` composite-literal construction, the package-level `http.Get`/`Head`/`Post`/`PostForm` helpers (which use `DefaultClient` implicitly), new `exec.Command` call sites, and direct shell interpreter execution all fail closed. Only `internal/netsec` and `internal/egress` — the packages that implement the sanctioned client — may construct one freely; the callers that predate the rule sit in a burn-down allowlist that a test forces to shrink, never grow. |
| `licenseboundary` | **PACKAGING-007** | Core Go files must carry `SPDX-License-Identifier: BUSL-1.1`, `clients/` Go files must carry `SPDX-License-Identifier: MPL-2.0`, `ee/` Go files must carry `SPDX-License-Identifier: LicenseRef-trstctl-EE`, copied code keeps its upstream identifier (`third_party/embedded-postgres` is MIT, the two generated files of `internal/protocols/spiffe/workloadpb` are Apache-2.0), and core may not import `ee/` outside the tagged attach seams. |
| `tlsverify` | **SEC-CWE-295** | `InsecureSkipVerify: true` (literal or assignment on a `tls.Config`) is allowed only in `internal/crypto/tlsprobe` — the discovery prober that inventories served certificates without trusting the connection — plus the single `mtls.LoopbackProbeClient` localhost liveness probe, and in `_test.go` files. Every other production path must verify. |
| `tlsdistrust` | **CR-071** | Direct `crypto/tls.Client`, `Dial`, `DialWithDialer` and `Dialer` construction is confined to `internal/crypto/trust` and the read-only certificate discovery probe. Credentialed raw clients call `trust.Client` or `trust.Dialer`. HTTP `TLSClientConfig` overrides outside their builders call `netsec.AdoptTLSConfig`, which keeps the scoped dialer and installs the active shipped/operator distrust list before the handshake. |
| `upsertarbiter` | **OPP-C01** | An `INSERT ... ON CONFLICT` upsert into a table that carries a second unique index must serialize on `pg_advisory_xact_lock` or handle `unique_violation` (23505): Postgres's speculative insertion can raise 23505 on the non-arbiter index while two identical inserts race (DP2-043/DP2-046). Scoped to `internal/store`; pre-existing sites sit in a reviewed, pinned baseline so a new site fails closed. |
| `txappend` | **STAGED-APPEND** | An event append (`events.Log.Append`/`Import`/`AppendAt*`, or any function that reaches one) inside a callback that holds a plain SQL transaction (`WithTenant`, `WithTenantProjection`, a privacy barrier, ...) is refused: the served log stages every ordinary core event's projection in the producer's tenant transaction, so an unbound append makes that projection run on a second session that waits on the locks this transaction holds until the datastore deadline (503 "datastore is busy"). Open the transaction with `store.WithTenantEvent` (or lend an already-open one with `store.BindTenantEventTx`) and pass the context it gives you. Inside a binder callback the append's context must come from the callback, not from outside it. The exemption list in `txappend.go` starts empty. |
| `licensegate` | **AN-9** | `(*license.Manager).Has`, `Mode` and `State` (calls and method values) may be called only from the attach seams (`cmd/trstctl/ee_attach.go`, `cmd/trstctl-signer/ee_attach.go`), `internal/license`, `ee/` (defense-in-depth re-checks), `cmd/trstctl-license`, `internal/editionledger`, and the display-only files listed with a reason in `licensegate.go`. `_test.go` files are exempt. The core families (PQC, PCAS, AGID, XREC, VDEC) take no license gate, so a check anywhere else is either a regression that gates a free capability or a commercial check that belongs at the attach seam. |

All thirteen rules resolve types, AST shapes, imports, file headers, and SQL clauses (not
substrings/source spelling), so
a future violation cannot slip past CI by aliasing a receiver, hiding a secret
behind a named type, mentioning `tenant_id` in a comment, or passing an
idempotency key to a logger. `cryptoboundary`, `tenantfilter`, and `eventsource`
run over their whole scope; `licenseboundary` applies repo-wide to Go file headers
and the core-vs-`ee/` import fence; `keymaterial` applies to a fail-closed default set of
packages plus any marker opt-in; `cryptoagility` applies to the crypto/signer
boundary where provider selection is dangerous; `netexec` blocks expansion of
ambient outbound/process surfaces; and served mutation coverage comes from both
the route registry and marker directives, so a missing comment cannot make an
HTTP mutation invisible.

## Marker directives (opt-in extension, fail-closed defaults)

Some rules apply to a fail-closed **default set** of packages (so a forgotten
marker cannot silently disable enforcement) and, in addition, wherever a package
or function opts in with a marker. Markers make a rule apply or, in one case,
sanction a single deliberate exemption; outside the one system-query hatch, they
never silence a finding.

- `//trstctl:repository` — marks a repository package outside `internal/store` so
  `tenantfilter` applies to it. (The orchestrator is already covered by default.)
- `//trstctl:keymaterial` — marks a package as key-handling so `keymaterial`
  applies to it. (`internal/crypto/secret` and `internal/crypto/seal` are covered
  by default, marker or not.)
- `//trstctl:mutation` — marks a handler function as a served mutation, so both
  `idempotency` (AN-5) and `eventsource` (AN-2) apply to it. HTTP routes with
  `mutation: true` are also covered automatically; the marker is the human-local
  declaration, not the only enforcement source.
- `//trstctl:system-query` — the **only** way to exempt a real DML statement from
  `tenantfilter`: it marks a single, deliberate cross-tenant **system** query (an
  auth-by-secret lookup whose tenant is not yet known, a cross-tenant
  dispatcher/sweep). It must lead the comment (`//trstctl:system-query <reason>`)
  and sit on, or just above, the statement. This keeps every cross-tenant query
  greppable and reviewed, rather than hidden by a missing predicate.

## Running it

```bash
go run ./tools/trstctllint ./...          # whole module (what `make lint` runs)
go run ./tools/trstctllint -tenantfilter=false ./...   # disable one rule for a run
go vet -vettool=$BIN ./...                # also usable as a vet tool
```

Each analyzer is independently testable with `go test ./tools/trstctllint/...`,
which uses `analysistest` fixtures under each analyzer's `testdata/`.

## No size or length budgets

The file-size budget (2,000 lines per served file) and the startup-function length
budget (140 lines) were removed on 2026-11-03 by the owner: they forced code to be
split or compressed to fit a number, which is not a product reason. A file or a
function is as long as its feature needs; split one when that makes it clearer to
read or test, not to satisfy a count.

## Escape hatch

There is **deliberately no blanket-ignore mechanism** — no `//nolint`, no
per-line suppression, no allowlist file. If a rule produces a false positive,
the only sanctioned fix is to **correct the rule itself in this package, with a
test fixture that captures the case** (add a clean fixture that must pass, or a
violating one that must fail). This keeps the non-negotiables un-violable and
keeps the rules honest: every refinement is encoded as a test.
