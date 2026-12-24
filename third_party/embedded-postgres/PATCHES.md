# trstctl security patch

This directory is a minimal source copy of
`github.com/fergusstrange/embedded-postgres` v1.34.0 under its MIT license
(Go module sum `h1:c6RKhPKFsLVU+Tdxsx8q0UxCHsvZZ/iShAnljRBXs6s=`). It is
compiled as `trstctl.com/trstctl/third_party/embedded-postgres`, not as a replaced
Go module, so its download checksum can route through the mandatory
`internal/crypto` boundary.

The upstream v1.34.0 lifecycle error sentinels, missing `bin/pg_ctl` check,
new version constants and nested runtime directory creation are included.
The upstream archive fetch's nil-response fix is subsumed by the fork's bounded,
fail-closed fetch. The fork's legacy `pg_ctl` options use v1.34.0 double-quote
semantics for Windows. Its default and `V16` select the committed, separately
vetted PostgreSQL 16.16.0 archive instead of upstream's unpinned 18.3.0 default
and 16.9.0 V16. The served wrapper passes `bundledPGVersion` explicitly and
does not trust this mutable library constant as its archive identity.

The behavior changes replace the library's startup and health-check
connection from `github.com/lib/pq` with the already-reviewed
`github.com/jackc/pgx/v5/stdlib` driver. The upstream library otherwise links
`lib/pq` into the shipped control plane; the Go vulnerability database marks
every published `lib/pq` version affected by GO-2026-6166, GO-2026-6168,
GO-2026-6170, GO-2026-6171, and GO-2026-6172, with no fixed release.

The fork also makes the Maven `.sha256` sidecar mandatory, fixes the upstream
nil-response cleanup path when that fetch fails, and computes archive digests
through `internal/crypto`. That sidecar establishes transport integrity only.

The served bundled-database path requires an explicit platform, version and
committed archive identity. Acquisition is bounded; the independent checksum
must match before extraction or any PostgreSQL executable runs. Each startup
derives a fresh private executable tree from authenticated bytes, checks TAR
paths, links, types and expansion bounds, and publishes only the complete tree.
Version/digest cache identity and verified publication prevent stale extracted
binaries from being accepted on a later start. Existing data and legacy caches
are preserved. Failure cleanup removes only resources created by this path.

Standalone upgrade checks set `OfflineArchiveSources` on the verified
database. Only a missing cache entry permits consulting those local files.
Acquisition and startup both verify the digest and refuse network fallback,
even if the cached archive disappears between those operations.

The macOS Intel and Apple silicon 16.16.0 JARs wrap the same universal archive
with an 8 MiB XZ dictionary. The server and verified loader share a platform
check. Apple silicon builds with cgo stream this archive through Apple's
Compression library in-process. Intel and pure-Go builds use the
dictionary-bounded XZ reader.
Both verify the complete decoded TAR size and SHA-256 before publishing the
private tree. File types, paths, modes and expansion limits use the same
rooted extractor. Other archive identities use the dictionary-bounded Go reader.

The legacy `NewDatabase` API remains separately scoped to existing test fixtures
and developer performance tools, including explicit `V16` (16.16.0) users. It
does not acquire the served path's provenance guarantee by sharing this source
directory. The startup-order regressions exercise `startBundledPostgres`; they
do not establish provenance or extraction safety for those legacy callers.

The source version and PostgreSQL executable version are independent pins. The
v1.34.0 source rebase initially left the served 16.15.0 binary unchanged. The
subsequent 16.16.0 security update independently verified the new JARs and inner
archives before changing the per-platform pins. Keep this patch while upstream
still imports `lib/pq`, and retain
separate checksum, official advisory and Trivy gates for the actual archive.

The served wrapper additionally holds an `OpenVerifiedCache` namespace through acquisition/startup. The operator-selected temporary anchor must be private, or root/current-user-owned and sticky; rooted child creation rejects links, foreign ownership and shared write access. Generic legacy `NewDatabase` cache behavior remains a separate finding. Actual wrapper regressions check ancestor rejection before acquisition, invalid port rejection, and native Stop errors.

Archive downloads retry what the server asks to retry: HTTP 429 and 500/502/503/504
get up to five more attempts, each after the server's `Retry-After` (capped at one
minute) or a 2/4/8/16/30-second backoff. HTTP 404 is retried the same way: the
archive is pinned by version and checksum, so its URL names a published artifact,
and Maven Central has answered 404 for one and 200 minutes later. Other statuses,
oversized responses and transport errors (a refused or unreachable network) fail at
once, so an offline host still fails fast. Many hosts starting together, such as a CI run's parallel
jobs, otherwise turned one rate-limited response from the mirror into a failed start.

New clusters default to `--locale=C --encoding=UTF8`. Upstream leaves both
unset, so `initdb` inherits the caller's locale: a service started without
`LANG` (a service manager, a container, cron) created a SQL_ASCII cluster that
stores unvalidated bytes and rejects JSON Unicode escapes above U+007F. The
served bundled path also sets both explicitly. Existing data directories are
unchanged because `initdb` runs only for a new cluster.

`pg_ctl start` and `pg_ctl stop` wait as long as the caller's start timeout allows
(`-t`), at least pg_ctl's own 60 seconds. A stop that gave up earlier left the server
running and the next start waited for it. The readiness check pauses a tenth of a
second between two attempts. Upstream asks without a pause, which takes the processor
from a server that recovers.

`Config.Ephemeral()` starts a server that does not force its writes to disk (`fsync=off`,
`full_page_writes=off`, `initdb --no-sync`). It is for the databases of tests, which live as
long as one test run. The served path never uses it.
