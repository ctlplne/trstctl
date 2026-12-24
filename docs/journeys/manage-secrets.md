# Manage application secrets

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    Independently proof-gated capability rows used by this journey (all `required`, all `served`): `dynamic_secret.registry`, `secret_sync.registry`, `secrets_residuals.kmip_wrapping_profile_negotiation`, `secrets_residuals.terraform_opentofu_native_sync`, `secrets_residuals.vault_kv_outbound_sync`, `secrets_residuals.vault_shim_acl_transit`.
    Core surfaces guarded by route and journey tests: `encrypted_secret_store`, `one_time_sharing`, `secret_scanning`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

## Goal

You will give your applications a safer way to hold the sensitive values they need —
database passwords, API tokens, encryption keys — by storing them encrypted, handing
out short-lived ones that expire on their own, and sharing one-off secrets with
authorized recipients in the same tenant. The outcome is fewer long-lived secrets
copied into config files and CI, each one encrypted at rest and recorded in a
tamper-evident log. This is for a developer or platform engineer who wants their
services to stop hard-coding secrets.

> **In the console:** the `/secrets` workspace presents the same store as a folder
> tree with a reference resolver, an environment diff, version history, an
> atomic bulk-import review, and a transit (encrypt / decrypt / HMAC) sub-console.
> See [The web console](../web-console.md).

## Before you start

- A running control plane and an API token from
  [Getting started](../getting-started.md) (`trstctl token create`).
- The CLI/API pointed at your server via `TRSTCTL_SERVER` and `TRSTCTL_TOKEN` — see
  [Getting started](../getting-started.md).
- The secrets surface is **off by default**. Enable it with `secrets.enable_api`, and
  set the master key-encryption key file (`TRSTCTL_SECRETS_KEK_FILE`, mode 0600) — the
  surface fails closed without it. See [Secrets](../features/secrets.md).

### Turn on the store for a local evaluation

The control plane keeps the store off until an administrator enables it.
From the same directory, with the same user and configuration as the running
service, validate the proposed setting before restarting. If the service
reads JSON, set `TRSTCTL_CONFIG_FILE` to the absolute path of that file in
both the check environment and the service configuration. Environment
settings override values from the file.

```sh
TRSTCTL_SECRETS_ENABLE_API=true trstctl --check-config
```

Confirm `secrets.enable_api: true` and the expected `secrets.kek_file` path.
Keep the existing encryption key and data directory. The check only inspects
the proposed configuration. To apply it, set `secrets.enable_api` to `true`
in the service configuration or set `TRSTCTL_SECRETS_ENABLE_API=true` in the
control plane's environment and restart it. For Compose, configure the
environment of the control plane service and recreate that service while
preserving its volumes. Setting a variable in a separate terminal leaves the
running process unchanged.

Open **Secrets & Access** and choose **Refresh**. A new store shows an empty
inventory. If access is denied, ask the administrator to check project
membership and `secrets:read`. A service error calls for checking the control
plane and its key file. Do not replace an existing encryption key to clear an
error.

## Served scope and deliberate boundaries

Every command below stays on a route or listener the running binary serves
today (see [Current limitations](../limitations.md) and
[Secrets](../features/secrets.md)):

- Served under `/api/v1/secrets/*`: the secret store (create, read, rotate,
  delete, recover, dual-control approvals), dynamic secret leases, one-time
  sharing, the dynamic PKI secret (CSR-first certificate-only by default, with an
  explicit deprecated certificate-and-key compatibility mode),
  machine login (`token`, Kubernetes SAT, AWS IAM, GCP, Azure, OIDC, generic
  JWT), outbound secret-sync, and Gitleaks-backed secret scanning. Short-lived
  API keys: `/api/v1/ephemeral/api-keys`. Transit encryption-as-a-service:
  `/api/v1/transit/*` and `trstctl-cli transit`. A Vault/OpenBao-compatible
  subset (`/v1/auth/token/lookup-self`, `/v1/secret/data/*`, `/v1/pki/sign/*`, `/v1/pki/issue/*`)
  serves stock `vault` CLI migration. KMIP is an opt-in mTLS listener for
  AES-256 SymmetricKey Create/Register/Get/Locate/Revoke/Destroy, KMIP 1.4
  Query/DiscoverVersions negotiation, and AES-GCM wrapped Get/Register.
- Deliberately outside this journey: appliance-specific KMIP templates, tenant
  self-service listener provisioning, and secret-store / API-key *discovery*
  of actual values — discovery records references only, never values
  ([Discovery & inventory](../features/discovery-and-inventory.md)).

## Steps

1. Point your client at the control plane and confirm the secrets surface is enabled.

   ```yaml
   secrets:
     enable_api: true
     machine_auth:
       - name: kubernetes
         tenant_claim: trstctl.io/tenant
         issuer: https://kubernetes.default.svc
         audience: trstctl
         jwks_file: /etc/trstctl/k8s-sa-jwks.json
         scopes: ["secrets:read"]
       - name: aws-iam
         tenant_id: 11111111-1111-1111-1111-111111111111
         server_id: trstctl.example.internal
         allowed_accounts: ["123456789012"]
         scopes: ["secrets:read"]
   ```

   ```sh
   export TRSTCTL_SERVER=https://localhost:8443
   export TRSTCTL_TOKEN=trst_...
   export TRSTCTL_CA_FILE="$PWD/trstctl-eval-ca.pem" # captured and inspected in Getting started
   export TRSTCTL_SECRETS_KEK_FILE=/etc/trstctl/secrets-kek
   ```

   -> the `/api/v1/secrets/*` routes answer for your tenant; with the key file absent
   they fail closed.

   Every machine-login method needs one explicit least-privilege permission source.
   Use static `scopes` for provider-specific methods. OIDC and generic JWT may use
   either static `scopes` or one trusted `scopes_claim`, but never both. trstctl
   refuses to start with an empty or ambiguous grant.

   The console's Secrets → **Access** tab covers the same grant flow in the
   browser — token minting, auth-method administration, and the machine-login
   session ledger; the CLI equivalents are `trstctl-cli access tokens create`,
   `secrets auth-methods list|disable|enable`, `secrets sessions list|revoke`,
   and `secrets login`. A successful machine login returns a scoped `trst_…`
   bearer once. Store it directly in the workload; the ledger retains only its
   hash, and revoking that session makes the bearer stop working immediately.
   Offboarding the member behind a machine login also revokes that bearer and
   marks its session revoked. Rehiring the member does not revive an earlier
   session, even if its start event is processed late.

   A machine login needs the tenant: pass `--tenant <tenant-id>` or set
   `TRSTCTL_TENANT` for the CLI, or send an `X-Tenant-ID` header with `curl`.
   [Secrets](../features/secrets.md#example-the-jwt-method-on-one-computer-from-the-key-to-a-secret)
   walks through a `jwt` login on one computer, from making the key to reading a
   secret and withdrawing the access again. The workload's principal is
   `jwt:<sub>`. To read a secret in a restricted environment it must first be made a
   member of the project; until then that secret answers `404`.

   After granting a workload credential, explicitly choose **Secret to verify** on
   the Machine access page. The check uses that exact name and the new bearer,
   without the human session cookie. It never substitutes the first stored secret.
   This selection chooses the verification target; the token's granted scopes
   still determine its permissions. Changing the name clears the earlier result.

2. Store a secret. Each value is sealed under envelope encryption (a fresh per-secret
   data key wrapped by the master key), bound to your tenant and path, and held only in
   wipeable memory — never as a copyable string. Every write is an immutable
   `secret.version.written` event. See [Secrets](../features/secrets.md).

   ```sh
   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/store \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"name":"db/password","value":"s3cr3t"}'
   ```

   The same step with the CLI. The file holds the real value, so keep it private and
   delete it afterward:

   ```sh
   umask 077
   cat > db-password.json <<'JSON'
   {"name":"db/password","value":"s3cr3t"}
   JSON
   trstctl-cli --idempotency-key store-db-password-1 secrets store put -f db-password.json
   rm db-password.json
   trstctl-cli secrets store get db/password
   ```

   -> the secret is stored as version 1; reading it back returns the latest live
   version.

   **Vault/OpenBao migration shortcut:** if your scripts already use the stock
   `vault` CLI, point it at the same server and use your trstctl API token as
   `VAULT_TOKEN`. The shim is intentionally limited to token lookup, KV v2 under
   `secret/`, CSR signing under `pki/sign/*`, and deprecated keypair generation
   under `pki/issue/*`; native trstctl routes remain the complete API.

   ```sh
   export VAULT_ADDR=https://localhost:8443
   export VAULT_TOKEN="$TRSTCTL_TOKEN"

   vault login -no-store "$VAULT_TOKEN"
   vault kv put secret/db username=payments password=s3cr3t
   vault kv get -format=json secret/db
   openssl ecparam -name prime256v1 -genkey -noout -out payments.key
   openssl req -new -key payments.key -subj '/CN=payments.internal' -out payments.csr
   vault write -format=json pki/sign/default csr=@payments.csr ttl=1h
   ```

   -> `vault kv` writes the same sealed, versioned store as `/api/v1/secrets/store`,
   and `vault write pki/sign/...` returns a short-lived certificate without the
   requester key. `pki/issue/...` remains available as a deprecated key-returning
   compatibility path and records its custody choice first. The shim accepts `Idempotency-Key`; when
   the stock CLI omits it, trstctl derives a replay key from method, path, and body so
   retries do not mint duplicates.

3. Create a small tree one secret at a time, or import up to 100 new names in one
   atomic command. Save a private JSON file such as
   `{"prefix":"app","values":{"db/user":"alice","db/password":"..."}}`, then run
   `trstctl-cli secrets store import -f import.json` or use the **Bulk secret import**
   review on `/secrets`. The JSON file contains real values: keep it private and
   delete it when no longer needed. The receipt lists names, versions and one batch
   ID, never values. If any name already exists or is reserved, the entire batch
   returns `409` and no name is imported. For direct HTTP use, send the same JSON
   to `POST /api/v1/secrets/store/import` with an `Idempotency-Key` header; an exact
   retry returns the original receipt.
   References use `${secret.path}` and expand only when the caller asks for
   `resolve=true`, so a normal read does not fan out across hidden dependencies.

   ```sh
   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/store \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"name":"app/db/user","value":"payments"}'

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/store \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"name":"app/db/dsn","value":"postgres://${secret.app/db/user}@db.service.local/payments"}'

   curl -fsS --cacert "$TRSTCTL_CA_FILE" "https://localhost:8443/api/v1/secrets/store/app/db/dsn?resolve=true" \
     -H "Authorization: Bearer $TRSTCTL_TOKEN"
   ```

   With the CLI, write each body to a private file and read with `--resolve true`:

   ```sh
   echo '{"name":"app/db/user","value":"payments"}' > app-db-user.json
   trstctl-cli secrets store put -f app-db-user.json
   trstctl-cli secrets store get app/db/dsn --resolve true
   ```

   -> each create response contains metadata only; the final response expands the
   referenced value for this tenant. A circular reference is a `409` problem response
   with a `cycle` field.

4. Rotate a long-lived secret to a new version. The served store creates a new version
   on write (old versions stay queryable), so a `PUT` rolls forward without losing
   history. If dual-control approvals are enabled, this first `PUT` opens the
   approval request and returns `403` until distinct approvers authorize the exact
   secret/action. This native-store `PUT` only records the next sealed value in
   trstctl; it does not rotate a credential at its backend. Provider rotation runs
   as a durable command for connector targets and for configured static providers
   (`allow_static_rotation`); dynamic-lease provider rotations fail before making
   any provider effect. See [Secrets](../features/secrets.md).

   ```sh
   ROTATE_KEY="$(uuidgen)" # keep this key until this exact change completes
   curl -sSi --cacert "$TRSTCTL_CA_FILE" -X PUT https://localhost:8443/api/v1/secrets/store/db/password \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $ROTATE_KEY" \
     -H 'Content-Type: application/json' \
     -d '{"value":"r0tat3d"}'
   ```

   The CLI equivalent replaces the value from a private file. It needs no `--force`,
   because it adds a version and removes nothing:

   ```sh
   echo '{"value":"r0tat3d"}' > rotated.json
   trstctl-cli --idempotency-key "$ROTATE_KEY" secrets store update db/password -f rotated.json
   ```

   -> if approvals are disabled, a new native-store version is recorded. If approvals
   are enabled, the requester gets `403` containing an exact `request_id` and
   `intent_digest`. The first `curl` shows the expected `403` body. Record those
   two fields without recording the secret value.
   Each approver signs in independently, checks that exact request in
   `GET /api/v1/approval-requests?status=pending`, then submits both bindings:

   ```sh
   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/store/approvals/db/password \
     -H "Authorization: Bearer $APPROVER_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"action":"rotate","request_id":"<request_id from 403>","intent_digest":"<intent_digest from 403>"}'

   cat > approval.json <<'JSON'
   {"action":"rotate","request_id":"<request_id from 403>","intent_digest":"<intent_digest from 403>"}
   JSON
   trstctl-cli --idempotency-key approve-db-password secrets approvals approve db/password -f approval.json
   ```

   -> the response shows `resource:"secret:db/password"` and the distinct approval
   count. After quorum, the original requester retries the identical `PUT` body
   with the **same** `$ROTATE_KEY`; a fresh key opens a different request. The
   requester cannot approve their own request. The console's Retry action keeps
   the original key while its page stays open; the separate Approvals page is
   where other signed-in custodians review the durable request.

   Beyond in-store version rotation, first review the exact effect-free plan with
   `secrets rotations preview`. It reads metadata only, performs no writes, contacts
   no connector, and needs no `Idempotency-Key`. The provider route runs
   connector-backed rotation (`secrets rotations run` with
   `"provider":"connector:<target>"`, atomically committing the local version plus
   sealed outbox command and returning `queued:true` until the worker delivers)
   and static-provider rotation (`"provider":"<dynamic-secret provider id>"` with
   `allow_static_rotation`, returning `queued:true` with a `command_id` that
   `secrets rotations get` follows through stage, cutover, verify and retire) —
   plus event-sourced schedules (`POST /api/v1/secrets/rotation-schedules`, then
   `/run-due`). Every response is metadata-only; no variant returns the new
   credential value. `dynamic-lease:<backend>` appears as an explicit blocker in
   preview and returns a stable `503` from execution before any provider effect.
   Payload shapes and the rotation-mode taxonomy are on the
   [Secrets feature page](../features/secrets.md).

   Rotating a database login has one trap. A static PostgreSQL rotation writes the
   new value as a complete connection URL (`postgres://user:password@host/db`) and
   alternates between two accounts, so the user name changes as well as the
   password. Seed the secret with a connection URL, not a bare password, or the
   preview blocks the rotation until you accept the change of form. The feature page
   has the full
   [PostgreSQL example](../features/secrets.md#example-a-postgresql-secret-that-rotates-between-two-accounts):
   the provider entry, the preview fields, what the application must do when the value
   changes, and a schedule. With the CLI:

   ```sh
   echo '{"key":"db/orders","provider":"orders","old_ref":"orders_app_a"}' > rotate.json
   trstctl-cli secrets rotations preview -f rotate.json
   trstctl-cli secrets rotations run -f rotate.json
   trstctl-cli secrets rotations get <command_id>
   ```

   A schedule needs no scheduler of your own: the leader runs due schedules every
   `secrets.rotation_scheduler_interval` (default one minute). Set
   `secrets.rotation_scheduler_enabled` to `false` only if you call
   `POST /api/v1/secrets/rotation-schedules/run-due` yourself. If a rotation
   cannot move forward, `secrets rotations get` shows `last_failure_cause`,
   `attempts` and `next_attempt_at`.

5. Read history or recover. The history lists each version with when it was written, by
   whom and by what (a person, a rotation, a recovery or an import), without values;
   reading one version's value is an explicit value read. Recovery republishes a version
   you name (`{"version": 1}`) or the one that was current at `at` as the next monotonic
   version.

   ```sh
   curl -fsS --cacert "$TRSTCTL_CA_FILE" "https://localhost:8443/api/v1/secrets/store/history/db/password?version=1" \
     -H "Authorization: Bearer $TRSTCTL_TOKEN"

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/store/recover/db/password \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"at":"2026-06-25T12:00:00Z"}'
   ```

   With the CLI. Recovery rewrites the current value, so the CLI asks for `--force`:

   ```sh
   trstctl-cli secrets store history db/password              # versions, times, writers
   trstctl-cli secrets store history db/password --version 1  # one value
   echo '{"version":1}' > recover.json
   trstctl-cli secrets store recover db/password -f recover.json --force
   ```

   -> the recovered value becomes the latest version; metadata and audit records do not
   contain plaintext secret material.

6. Review and test developer access without exposing the value. Open **Secrets → Use
   secrets in apps** (`/secrets/developer`), choose one secret, name its environment
   variable, and explicitly decide whether `${secret.path}` references should
   resolve. **Review access plan** makes an effect-free served request and returns
   the exact CLI, API, and TypeScript instructions plus the current version,
   `secrets:read` boundary, recovery steps, and a keyed fingerprint. Only a ready,
   unchanged plan enables the separate test. The test performs the real secret read,
   verifies the exact name and version, and displays only that metadata receipt.

   To perform the same review in automation:

   ```sh
   printf '%s\n' '{"name":"app/db/dsn","env_var":"DATABASE_URL","resolve":true}' > access-plan.json
   trstctl-cli secrets access preview -f access-plan.json
   ```

   Then run a developer process with secrets injected at start. `trstctl-cli run`
   reads each mapped secret through the served store, places it in the child process
   environment, streams the child stdout/stderr/stdin, and returns the child's exit
   code. trstctl never prints the injected value and wipes the fetched byte buffers
   after the child exits.

   ```sh
   trstctl-cli run --secret DB_PASSWORD=db/password -- ./payments-api
   trstctl-cli run --resolve --secret DATABASE_URL=app/db/dsn -- ./payments-api
   ```

   Replace `./payments-api` with your trusted application. Verify it can use
   the new credential, for example by reading a test row. Keep environment
   variables out of debug output and logs. If access
   fails, correct the named secret, reference, tenant, or permission and retry the
   reviewed plan. If the secret version changed, review again before execution.

7. Hand an application a short-lived backend credential it cannot hoard. In the
   console, open **Secrets → Automatic sources → Create a temporary database or cloud
   credential**. Choose a real configured connection and an allowed role, review the
   zero-write/zero-call plan, create once, move the reveal-once credential directly to
   the workload, then revoke it and prove the same login is dead. Dynamic leases return
   the credential once; later reads show only metadata. When the TTL expires, the served
   leaseworker queues backend revocation through the outbox, so a crash does not silently
   drop the revoke. Operators must wire the named provider backend before a tenant can
   issue from it. The built-in backend types are `postgresql`, `mysql`,
   `mongodb`, `aws-iam`, `gcp-iam`, `azure-entra`, `kubernetes`, and `redis`; each
   creates a scoped credential in the target system and revokes it when the lease
   closes.

   ```sh
   # Discover safe setup recipes and this tenant's configured provider IDs.
   trstctl-cli secrets leases providers

   cat > dynamic-lease.json <<'JSON'
   {"provider":"payments-db","role":"readonly","ttl_seconds":900}
   JSON

   # This first call is effect-free: no provider call, event, audit row, or outbox write.
   trstctl-cli secrets leases preview -f dynamic-lease.json

   # Execute the unchanged reviewed request with one stable key for ambiguous retries.
   # Console execution also carries the returned preview fingerprint and refuses stale plans.
   trstctl-cli --idempotency-key payments-db-readonly-1 secrets leases issue -f dynamic-lease.json

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/leases \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"provider":"payments-db","role":"readonly","ttl_seconds":900,"preview_fingerprint":"<request_fingerprint>"}'

   curl -fsS --cacert "$TRSTCTL_CA_FILE" https://localhost:8443/api/v1/secrets/leases/<lease-id> \
     -H "Authorization: Bearer $TRSTCTL_TOKEN"

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/leases/<lease-id>/renew \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/json' \
     -d '{"extend_seconds":900}'

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/leases/<lease-id>/revoke \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $(uuidgen)"

   # The same three steps with the CLI. Revoking ends the credential, so it needs --force.
   trstctl-cli secrets leases get <lease-id>
   echo '{"extend_seconds":900}' > renew.json
   trstctl-cli secrets leases renew <lease-id> -f renew.json
   trstctl-cli secrets leases revoke <lease-id> --force
   ```

   -> catalog and preview responses contain no secret reference or credential value;
   the issue response contains the credential once; get, renew, and revoke contain
   only lease id, provider, role, state, and timestamps. If the provider configuration,
   role, TTL, tenant, or caller changed after review, issue returns `409` before any
   backend call. Review again instead of forcing the stale plan.

8. Review, issue, prove, and retire a short-lived API key for automation that should
   not keep a reusable bearer credential. Preview is effect-free and permission-
   attenuated: it writes nothing, calls nothing outside trstctl, and refuses any
   scope the current caller does not already hold. Its server-keyed fingerprint binds
   the exact tenant, caller, subject, scopes, and TTL to execution.

   ```sh
   cat > ephemeral-api-key.json <<'JSON'
   {"subject":"<authenticated subject>","scopes":["access:read"],"ttl_seconds":900}
   JSON

   # Replace <authenticated subject> with the exact subject of this caller's
   # bearer or machine login. Another person's subject is refused.

   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/ephemeral/api-keys/preview \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H 'Content-Type: application/json' \
     --data-binary @ephemeral-api-key.json > ephemeral-api-key.preview.json

   jq --slurpfile review ephemeral-api-key.preview.json \
     '. + {preview_fingerprint: $review[0].request_fingerprint}' \
     ephemeral-api-key.json > ephemeral-api-key.reviewed.json

   trstctl-cli ephemeral api-keys preview -f ephemeral-api-key.json
   trstctl-cli --idempotency-key ci-preview-key ephemeral api-keys issue -f ephemeral-api-key.reviewed.json
   ```

   -> preview shows `effect_free: true`, zero preview writes/effects, the normalized
   request, recovery instructions, verification instructions, and the fingerprint.
   Issue returns `token` exactly once plus `id`, `subject`, `scopes`, and `expires_at`.
   If the response is uncertain, retry the byte-identical issue command with
   `ci-preview-key`; do not invent a second recovery key.

   Use the bearer against an endpoint allowed by one reviewed scope. Confirm its
   non-secret metadata appears under `GET /api/v1/access/api-tokens`, revoke it by id,
   and confirm the bearer then receives `401`. If it is not revoked manually, the
   leaseworker expires it and the ledger shows `revoked_at`. The web console performs
   this review, reveal-once verification, and immediate revocation journey without
   browser storage or the human session cookie.

9. Hand an application a short-lived certificate while its private key stays where it
   will run. Generate the CSR beside the workload, then send only that public request
   to the separate signing service. The issued serial is recorded on the revocation
   pipeline and the public leaf is projected into certificate inventory. See
   [Secrets](../features/secrets.md).

   In the console, open **Secrets → Automatic secret sources → Certificate request**. The three-step
   journey first configures custody/name/lifetime, then asks the server to review the
   exact CA, profile, key, revocation, audit, effects, recovery, and verification plan
   without signing or writing. Only a ready, unchanged plan enables **Issue reviewed
   certificate**. The last step isolates certificate/private-key output in a
   reveal-once panel and keeps the verification checklist beside it.

   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out payments.key
   openssl req -new -key payments.key -subj '/CN=payments.internal' -out payments.csr
   jq -n --rawfile csr payments.csr '{csr_pem:$csr,ttl_seconds:900}' > pki-request.json
   trstctl-cli secrets pki preview -f pki-request.json
   trstctl-cli --idempotency-key payments-pki-1 secrets pki -f pki-request.json
   ```

   -> you get back a short-lived certificate and no private key; `payments.key` never
   left the workload environment. Supplying `common_name` instead is the deprecated
   key-returning mode and creates an `issuance.server_side_keygen` Audit receipt first;
   a tenant with control-plane key generation off refuses it with `409` and names
   `csr_pem`.
   Keep the returned `certificate_id`: it identifies the exact inventory row for
   `POST /api/v1/certificates/bulk-revoke`. The console links to that row in
   **Certificates → Revocation** even after the one-time certificate reveal closes.
   To revoke through the CLI, write
   `{"certificate_ids":["<certificate_id>"],"reason":"keyCompromise"}` to a
   local JSON file and run
   `trstctl-cli --idempotency-key payments-pki-revoke-1 certificates bulk-revoke -f revoke.json`.
   Use a token with `certs:issue` and `identities:write`, then read the certificate
   and signed CRL or OCSP response to confirm issuer revocation.
   The preview returns `request_fingerprint`; automation may copy it into
   `preview_fingerprint` in the issue request so any changed CA, custody input,
   profile, principal, tenant, or TTL fails closed and requires a new review.

10. Share a one-off secret with an authorized recipient in your tenant.

   The recipient needs the share token and an authenticated session or API token
   with `secrets:read` in the same tenant. This workflow returns a token, not a public
   URL. Deliver it through a secure channel; the recipient opens **Secrets → One-time
   secret sharing** and pastes it into **Share token**. A share ends at consumption
   or expiry; individual cancellation before expiry is not currently available.

   First review the lifetime. This request deliberately contains no secret value and
   has no side effects:

   ```sh
   cat > share-preview.json <<'JSON'
   {"ttl_seconds":300}
   JSON
   trstctl-cli secrets shares preview -f share-preview.json
   ```

   -> confirm `ready:true`, `effect_free:true`, empty `preview_writes` and
   `preview_external_effects`, the effective lifetime, recovery/verification steps,
   and `request_fingerprint`. Put that fingerprint into the create request:

   ```sh
   cat > share-create.json <<'JSON'
   {"value":"one-time-token","ttl_seconds":300,"preview_fingerprint":"<request_fingerprint>"}
   JSON
   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/shares \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: share-one-off-1" \
     -H 'Content-Type: application/json' \
     --data-binary @share-create.json
   ```

   The CLI does the same from the same file:
   `trstctl-cli --idempotency-key share-one-off-1 secrets shares create -f share-create.json`.

   -> the API returns the bearer token once. The server stores only the token hash and
   the sealed value, so the share survives an API restart but a database reader still
   cannot redeem it. If the response is interrupted, repeat the exact create request
   with `share-one-off-1`; the idempotency ledger returns the same original response.
   Never switch to a new key until the old request has a definite outcome.

   In the console, open **Secrets → One-time secret sharing**, enter the value and
   lifetime, and choose **Review without creating**. The review says what will happen
   and explicitly confirms nothing has been stored or sent. **Create reviewed share**
   sends the value for the first time. If the connection breaks, **Retry same reviewed
   share** keeps the same recovery key and cannot mint a duplicate.

   ```sh
   SHARE_REDEEM_KEY="$(uuidgen)" # retain for retries of this exact request
   curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST https://localhost:8443/api/v1/secrets/shares/redeem \
     -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     -H "Idempotency-Key: $SHARE_REDEEM_KEY" \
     -H 'Content-Type: application/json' \
     -d '{"token":"<returned-token>"}'
   ```

   The CLI equivalent, run by the colleague with their own credentials:

   ```sh
   echo '{"token":"<returned-token>"}' > redeem.json
   trstctl-cli --idempotency-key "$SHARE_REDEEM_KEY" secrets shares redeem -f redeem.json
   ```

   The colleague signs in as themselves (a person or an API token with `secrets:read`
   in the same tenant) and uses a `SHARE_REDEEM_KEY` of their own, not the key the
   creator used. A second redemption of the same token answers `404`; retrying with
   the same key returns the first answer again.

   -> a new redemption consumes the share once; another new request fails. If the
   response is interrupted, retry the identical authenticated request with its
   original `Idempotency-Key` to recover the original value. The console offers
   **Retry same redemption** and keeps that key only in memory: keep the page open
   and the token unchanged until the result is known. The bearer token and value
   are never written to the audit/event log. The nearby **Secret-change
   approvals** panel shows the separate dual-control queue for rotate, recover, and
   delete actions.

11. Push a stored secret to a configured external target when a platform needs a copy.
   The served sync path writes a sealed outbox row first, then delivers through the
   configured pusher. The served catalog covers AWS Secrets Manager, GCP Secret
   Manager, Azure Key Vault, GitHub Actions, GitLab CI/CD variables, Vercel project
   environment variables, generic CI JSON endpoints, and Kubernetes Secrets. Use
   `GET /api/v1/secrets/syncs/targets` to see which targets are configured on the
   current control plane. A deployment administrator first adds a tenant-bound
   `secret_integrations.sync_targets` entry to the [deployment configuration](../configuration.md#secrets-credentials-at-rest),
   supplies its provider-specific fields and `file:` or `secret://` credential
   references (the [sync target fields](../configuration.md#sync-target-fields-by-kind)
   list each kind's fields with an example), and restarts the control plane. The Secrets console then lists that
   configured target. Operations → **Where credentials are installed** manages
   certificate deployment connectors; it does not register secret sync targets.

   ```sh
   curl -fsS -H "Authorization: Bearer $TRSTCTL_TOKEN" \
     "$TRSTCTL_URL/api/v1/secrets/syncs/targets"

   cat > secret-sync.json <<'JSON'
   {"name":"sync/source","target":"github-actions","remote_key":"DB_PASSWORD"}
   JSON
   trstctl-cli --idempotency-key sync-db-password-1 secrets syncs run -f secret-sync.json
   ```

   -> the response returns `job_id` and queue metadata; `delivered:false` means
   the request returned before the worker ran. Keep the job ID and read
   `GET /api/v1/secrets/syncs/{job_id}` with `secrets:read` for the current
   `pending`, `delivered`, or `failed` result, attempt count, and timestamps.
   The console polls this receipt while visible and puts `job_id` in the URL so
   an operator can reopen it. A failed receipt calls for checking target
   configuration and audit events before reviewing and queueing a new sync.
   Neither response contains the secret value, digest, or target error. Confirm
   the destination with its own read interface before treating delivery as
   independently verified.

   Four read-only posture commands map the wider sync/injection estate before
   you rely on it: `trstctl-cli secrets cloud-secret-managers` (cloud
   discovery + sync coverage), `secrets kubernetes-operator` (the
   `TrstctlSecretSync` CRD and its Helm-owned residual limits),
   `secrets workload-injection` (the `TrstctlSecretInjection` CRD and the
   `trstctl-agent --secret-inject` sidecar), and `secrets unvaulted`
   (leaked-secret findings and multi-vault visibility). Their response shapes
   are on the [Secrets feature page](../features/secrets.md); none return
   secret values.

12. Scan a repository or CI workspace for committed secrets. Run
    `tools/gitleaks/install.sh` during image build or host provisioning to install the
    checksum-verified Gitleaks `v8.27.2` release tarball (the script is in the source
    repository, not in the release archive; with the archive, download that Gitleaks
    release from the Gitleaks project and check it against its published checksum), then set
    `TRSTCTL_SECRETS_GITLEAKS_BIN` to that binary's absolute path outside every
    scan root. The served scan uses the pinned default rule set (`213` rules) plus
    trstctl's own `6`, so a default scan reports `rules_active: 219`. It
    redacts the match, and records only
    rule/file/line/fingerprint metadata into discovery and graph. In the Secrets
    console, **Start a scan** focuses the exact path and mode form. Continuous
    repository ingress is a separate provider-webhook setup; the generic Discover
    source picker does not register a repository webhook.

   ```sh
   # The path must lie inside <scan root>/<tenant ID>/, where <scan root> is an entry
   # of secrets.scan_roots. A path such as "." is refused with "path is outside the
   # configured scan roots". Check the code out under that directory first.
   cat > secret-scan.json <<'JSON'
   {"path":"/var/lib/trstctl/scan/<tenant-id>/payments-api"}
   JSON
   trstctl-cli secrets scans preview -f secret-scan.json
   # Put the returned request_fingerprint in preview_fingerprint, then execute.
   # Reuse the same idempotency key for an interrupted retry.
   trstctl-cli --idempotency-key ci-secret-scan-1 secrets scans run -f reviewed-secret-scan.json

   cat > deep-secret-scan.json <<'JSON'
   {"path":"/var/lib/trstctl/scan/<tenant-id>/payments-api","mode":"git_history","custom_rules_path":"/var/lib/trstctl/scan/<tenant-id>/gitleaks-custom-rules.toml"}
   JSON
   trstctl-cli --idempotency-key ci-secret-scan-deep-1 secrets scans run -f deep-secret-scan.json

   trstctl-cli secrets scans staged-diff --repo .
   trstctl-cli secrets scans pre-commit install --repo .
   trstctl-cli secrets scans staged-diff --repo . --base origin/main --head HEAD --advisory

   trstctl-cli secrets scans third-party
   cat > third-party-scan.json <<'JSON'
   {"source":"acme/slack","artifact_path":"/var/lib/trstctl/exports/slack.jsonl","event":"message_export"}
   JSON
   trstctl-cli --idempotency-key third-party-scan-1 \
     secrets scans third-party ingest slack -f third-party-scan.json

   curl -fsS --cacert "$TRSTCTL_CA_FILE" "https://localhost:8443/api/v1/discovery/findings?run_id=<run-id>" \
     -H "Authorization: Bearer $TRSTCTL_TOKEN"
   ```

   -> preview proves the normalized target, scanner, rule floor, effects, and
   recovery steps without starting a process or writing state. A changed target,
   mode, rules file, tenant, or caller makes execution fail with `409` before
   Gitleaks starts. The served scan response shows the `run_id`, `mode`, `capabilities`,
   `rules_active`, and redacted findings. Deep mode scans full Git history with
   the default Gitleaks rules plus additive custom `[[rules]]` fragments.
   Third-party artifact mode covers CI logs, container-registry metadata, and
   Slack/Jira exports through artifact-path ingest; native provider polling
   and signature validation remain documented shortfalls. The local
   staged-diff scanner needs no server, scans only staged Git blobs or the
   head side of an explicit CI diff, and also drops the raw secret value. If the
   reviewed server run fails or its response is interrupted, retry the identical
   body with the same idempotency key; trstctl retries a pre-recording failure or
   replays the completed run instead of scanning twice. The console's **Open
   discovery run** handoff keeps `run_id` in the URL, asks the server for only
   that run's findings, visibly shows the active run scope, and offers **Show all
   findings** to remove it. It never mixes other scan runs into the initial proof.

## Where next

- [migrate-from-existing-ca.md](migrate-from-existing-ca.md) — consolidate your
  certificates the same way.
- [onboard-a-team.md](onboard-a-team.md) — isolate each team's secrets in its own
  tenant.

**Journey:** J7
**Steps through:** F37, F38, F39, F35, F36, F63, F64, F65, F66, F67, F68, F60
