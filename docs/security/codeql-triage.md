# CodeQL alert triage

GitHub code scanning runs CodeQL's `security-extended` suite on every push. This page records why each alert that was closed without a code change is not a defect, so the decision can be reviewed in git and not only in the GitHub interface.

Reviewed 2026-12-06 at commit `e567263d8`: 75 open alerts, each read from source to sink. None was an exploitable defect. Four places were hardened while reading them: the EST mutual-TLS listener now sets `X-Content-Type-Options: nosniff`, the agent's enrollment proxy relays only enrollment content types, the unused SAML redirect accepts only same-site relative paths, and the CI-log collector has a zip-traversal test.

New alerts are triaged the same way: a real defect gets a fix and a test; anything else gets a row here with the guard that makes it safe.


## `go/allocation-size-overflow`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 114 | `internal/agent/accessgateway/console.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 115 | `internal/dynsecret/active_directory_prepared_json.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 116 | `internal/crypto/netdevice_cli.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 117 | `internal/hostaccounts/preparation.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 118 | `internal/hostaccounts/preparation.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 121 | `internal/crypto/secret/jsonbytes.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 122 | `internal/dynsecret/network_api.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 128 | `internal/secretsync/webhook.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 137 | `internal/api/discovery.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 139 | `internal/discovery/oauthgrant/oauthgrant.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 141 | `internal/events/append_grant.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 144 | `internal/discovery/netscan/range.go` | false positive | Explicitly bounded before the allocation: hosts*len(ports) <= remaining (netscan/range.go). |
| 145 | `internal/discovery/segmentscan/segmentscan.go` | false positive | Explicitly bounded before the allocation: hosts*len(ports) <= remaining (segmentscan.go). |
| 147 | `internal/events/event_id_index.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 150 | `internal/secretsync/value_digest.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 159 | `internal/crypto/composite.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |
| 160 | `internal/privacyref/privacyref.go` | false positive | The size is the length of data already in memory plus a small constant. Shipped builds are 64-bit; the one 32-bit target (the connector WebAssembly module) is capped at 256 MiB of memory, so the sum cannot wrap. |

## `go/clear-text-logging`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 77 | `internal/agent/relay/host_reprotect.go` | false positive | The variable named passwordPath is the path of a staged file, not the password. The logged value is the error from ExecuteOnHost, which carries paths only (connector/iis/iis.go). |
| 78 | `internal/agent/relay/hostrenew.go` | false positive | The variable named passwordPath is the path of a staged file, not the password. The logged value is the error from ExecuteOnHost, which carries paths only (connector/iis/iis.go). |

## `go/command-injection`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 113 | `internal/crypto/sshgateway/shell.go` | false positive | Privileged-access gateway: the session opener's command is sent over SSH to the target, never run in the control plane. Each exec is parsed and judged by the access rules first (sshcommand.go); opener-only, ticket-bound session (pam_browser.go). |

## `go/cookie-secure-not-set`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 135 | `internal/crypto/crewjamsaml/samlsp/request_tracker_cookie.go` | won't fix | Vendored SAML middleware that trstctl never constructs; an expiring (delete) cookie. |
| 136 | `internal/crypto/crewjamsaml/samlsp/session_cookie.go` | won't fix | Vendored SAML middleware that trstctl never constructs; an expiring (delete) cookie. |
| 142 | `internal/agent/accessgateway/browser_tunnel.go` | won't fix | Loopback CLI tunnel cookie served over plain HTTP on 127.0.0.1; HttpOnly and SameSite=Strict. Secure would stop it working. |

## `go/disabled-certificate-check`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 55 | `internal/crypto/tlsprobe/tlsprobe.go` | won't fix | The TLS prober inventories whatever certificate a host serves; the connection is never trusted and carries no data. |
| 82 | `test/interop/agentframeworks/cmd/a2aagent/main.go` | used in tests | Test interop tool; its VerifyConnection checks the chain to the agent CA and the agent ID. |

## `go/insecure-tls`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 152 | `internal/crypto/tlsprobe/tlsprobe.go` | won't fix | The TLS prober accepts TLS 1.0 on purpose so it can detect and report legacy servers; the connection is never trusted and carries no data. |

## `go/log-injection`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 65 | `internal/projections/projections.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 67 | `internal/projections/projections.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 69 | `internal/projections/projections.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 79 | `internal/orchestrator/commands.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 84 | `internal/orchestrator/commands.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 146 | `internal/observ/middleware.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 153 | `internal/api/internal_error_log.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 154 | `internal/server/agent_broker.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 155 | `internal/server/agent_broker.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 156 | `internal/server/attested_issuance.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 157 | `internal/projections/ticket_note.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |
| 158 | `ee/provider/handler.go` | false positive | Structured slog call with a constant message; the value is an attribute, and the production JSON/text handlers (internal/logging) escape newlines. |

## `go/path-injection`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 38 | `internal/secretscan/gitdiff.go` | false positive | Path is confined before use: safeGitPath in gitdiff.go, under the same configured scan roots. |
| 47 | `internal/secretscan/gitleaks.go` | false positive | Path is confined before use: normalizeTarget and resolveAllowedPath (EvalSymlinks + safefile.ContainsPath against configured scan roots) in gitleaks.go. |
| 48 | `internal/secretscan/gitleaks.go` | false positive | Path is confined before use: normalizeTarget and resolveAllowedPath (EvalSymlinks + safefile.ContainsPath against configured scan roots) in gitleaks.go. |
| 49 | `tools/dodcensus/substrate_broker.go` | false positive | Path is confined before use: Build-time census tool, not shipped: scopedBrokerRelativePath with per-component Lstat and pathWithin. |
| 50 | `tools/dodcensus/substrate_broker.go` | false positive | Path is confined before use: Build-time census tool, not shipped: scopedBrokerRelativePath with per-component Lstat and pathWithin. |
| 85 | `internal/connector/localops_sync_other.go` | false positive | Path is confined before use: allowedPath in connector/localops.go: canonical parent, operator-approved roots, symlinks refused. |
| 88 | `internal/connector/localops.go` | false positive | Path is confined before use: allowedPath in connector/localops.go: canonical parent, operator-approved roots, symlinks refused. |
| 89 | `internal/connector/localops.go` | false positive | Path is confined before use: allowedPath in connector/localops.go: canonical parent, operator-approved roots, symlinks refused. |
| 130 | `internal/secretscan/gitleaks.go` | false positive | Path is confined before use: normalizeTarget and resolveAllowedPath (EvalSymlinks + safefile.ContainsPath against configured scan roots) in gitleaks.go. |
| 133 | `internal/secretscan/gitleaks.go` | false positive | Path is confined before use: normalizeTarget and resolveAllowedPath (EvalSymlinks + safefile.ContainsPath against configured scan roots) in gitleaks.go. |
| 140 | `internal/agent/drift/confined.go` | false positive | Path is confined before use: os.Root-based confinement in agent/drift/confined.go. |

## `go/reflected-xss`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 59 | `internal/agent/enrollproxy/failover.go` | false positive | Reverse-proxy passthrough for the enrollment API. The proxy now relays only an allowlist of enrollment content types (502 otherwise) and sets nosniff. |
| 81 | `internal/api/aisurface_evidence_tools.go` | false positive | Replays the API's own JSON response; the content type is restricted to application/json or problem+json before the write, and nosniff is set on every listener. |
| 131 | `internal/api/mutation.go` | false positive | Replays the API's own JSON response; the content type is restricted to application/json or problem+json before the write, and nosniff is set on every listener. |
| 132 | `internal/api/mutation.go` | false positive | Replays the API's own JSON response; the content type is restricted to application/json or problem+json before the write, and nosniff is set on every listener. |
| 148 | `internal/observ/middleware.go` | false positive | statusRecorder.Write is a passthrough wrapper; it adds no content and the wrapped handler sets the content type. nosniff is set on every listener. |
| 151 | `ee/provider/handler.go` | false positive | Replays the API's own JSON response; the content type is restricted to application/json or problem+json before the write, and nosniff is set on every listener. |

## `go/regex/missing-regexp-anchor`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 104 | `internal/discovery/cloudsecret/apikeys.go` | false positive | A secret-scanner pattern: it must match a webhook URL anywhere in scanned text. It is not a host check and gates no trust decision. |

## `go/sql-injection`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 124 | `internal/server/pam_browser_console.go` | false positive | Browser SQL console: the opener's SQL goes to the session's one target database through the gateway, not to trstctl's own database. Each statement is judged by the access rules; size-bounded, opener-only (pam_browser_sql.go). |

## `go/unvalidated-url-redirection`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 134 | `internal/crypto/crewjamsaml/samlsp/middleware.go` | won't fix | Vendored SAML middleware that trstctl never constructs (only ParseMetadata and saml.ServiceProvider are used). The sink was hardened anyway to accept only same-site relative paths. |

## `go/weak-sensitive-data-hashing`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 5 | `internal/crypto/detrand/detrand.go` | false positive | Deterministic salt/IV stream for reproducible PKCS#12/JKS encoding. The salt is public by design; the private key is also an input, so the output is not an offline password check. |
| 29 | `internal/crypto/hash.go` | false positive | Artifact checksum and optional HMAC writer; not a password-storage or password-verifier path. |
| 83 | `internal/crypto/hash.go` | false positive | Generic SHA-256 digest helper. Callers hash server-generated high-entropy secrets and bearer tokens (enrollment secrets, workload tokens) and artifact data, not human-chosen passwords. |
| 101 | `internal/crypto/hash.go` | false positive | Generic SHA-256 digest helper. Callers hash server-generated high-entropy secrets and bearer tokens (enrollment secrets, workload tokens) and artifact data, not human-chosen passwords. |
| 107 | `internal/crypto/pgsignin/pgsignin.go` | won't fix | PostgreSQL md5 password authentication: the hash is dictated by the wire protocol. |
| 108 | `internal/crypto/pgsignin/pgsignin.go` | won't fix | PostgreSQL md5 password authentication: the hash is dictated by the wire protocol. |
| 109 | `internal/crypto/mysqlsignin/mysqlsignin.go` | won't fix | MySQL caching_sha2_password: the hash is dictated by the wire protocol. |
| 110 | `internal/crypto/mysqlsignin/mysqlsignin.go` | won't fix | MySQL caching_sha2_password: the hash is dictated by the wire protocol. |
| 111 | `internal/crypto/mysqlsignin/mysqlsignin.go` | won't fix | MySQL mysql_native_password: the hash is dictated by the wire protocol. |
| 112 | `internal/crypto/mysqlsignin/mysqlsignin.go` | won't fix | MySQL mysql_native_password: the hash is dictated by the wire protocol. |
| 119 | `internal/crypto/netdevicetest/netdevicetest.go` | used in tests | Network-device test simulator (netdevicetest), not shipped product code. |
| 120 | `internal/crypto/netdevicetest/netdevicetest.go` | used in tests | Network-device test simulator (netdevicetest), not shipped product code. |
| 123 | `internal/crypto/netdevicetest/api.go` | used in tests | Network-device test simulator (netdevicetest), not shipped product code. |
| 143 | `internal/crypto/mysql_native_verifier.go` | won't fix | MariaDB native-password verifier: the hash is dictated by the wire protocol. |

## `go/zipslip`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 106 | `internal/scancollect/registry.go` | false positive | Entry names are cleaned with path.Clean("/"+name)[1:], then writer.path refuses '..' and absolute paths and files open with O_EXCL (scancollect.go). Traversal is covered by tests. |
| 149 | `internal/scancollect/cilogs.go` | false positive | Entry names are cleaned with path.Clean("/"+name)[1:], then writer.path refuses '..' and absolute paths and files open with O_EXCL (scancollect.go). Zip traversal test: cilogs_traversal_test.go. |

## `js/clear-text-storage-of-sensitive-data`

| Alert | File | Closed as | Why |
|---|---|---|---|
| 15 | `web/src/lib/gridViews.ts` | false positive | Stores grid column ids, sort state and sanitized labels only; sanitizeViewMetadata drops sensitive keys and values first. 'secret' in the flagged name is a column name. |
