# trstctl attested issuance — GitHub Action

Issue a short-lived X.509 certificate from a workflow **without the pipeline
holding a trstctl secret**. The workflow proves who it is with its ambient
GitHub OIDC token; trstctl's `github_oidc` attestor verifies issuer, audience,
expiry and the allowed repository owners against GitHub's JWKS, and only then
signs. With a self-authenticating trust source the same verified token is also
the credential: no API token exists in the pipeline. Where a tenant prefers an
API token, scope it to `certs:attest` alone — it cannot issue without the proof,
approve, configure, or revoke. Either way the private key is generated inside the runner and never
leaves it.

## Sample workflow

The first release carrying the bounded/fork-closed Action is `v0.6.0`. Do not
replace it with `main`: the tag is created only by the gated release workflow,
which publishes the Action archive, `SHA256SUMS`, and SLSA provenance. Until
that tag exists in GitHub, the release is not published and this example is
intentionally unavailable.

```yaml
name: issue-deploy-cert
on: [push]
permissions:
  id-token: write   # what makes the OIDC token available
  contents: read
jobs:
  issue:
    runs-on: ubuntu-latest
    steps:
      - uses: ctlplne/trstctl/clients/github-action@v0.6.0
        id: cert
        with:
          url: https://trstctl.example.com
          tenant: 6d1f0c2e-7b1a-4a7e-9c6b-2f3e4d5c6b7a   # no secret: the OIDC token is the credential
          audience: trstctl
          ttl-seconds: "900"
      - run: openssl x509 -in "${{ steps.cert.outputs.certificate }}" -noout -subject -dates
```

The `tenant` input names the trstctl tenant whose self-authenticating
`github_oidc` trust source admits this owner or repository ID. To keep an API
token instead, set `token: ${{ secrets.TRSTCTL_CI_TOKEN }}` (scoped to
`certs:attest` only) and omit `tenant`; the Action refuses to run with neither.

## Server-side setup

1. Create a `github_oidc` trust source for the tenant
   (`POST /api/v1/workloads/attester-trust-sources`, or the console's
   Workloads page) using an issuer administrator token with `issuers:write`:
   issuer `https://token.actions.githubusercontent.com`, the
   audience your workflows request, GitHub's JWKS, and
   `self_authenticating: true`. Set `allowed_owner_ids` to admit the owner's
   repositories, `allowed_repository_ids` to admit specific repositories, or
   both to require both conditions. Supply IDs as decimal strings from your
   GitHub administration records. Optional `allowed_owners` names add a
   case-insensitive check. The OIDC token is then accepted as the bearer credential of
   `POST /api/v1/workloads/attested-issuance` alone, for that tenant, with
   nothing but `certs:issue` there, and it must be the same token the request
   carries as `payload_base64`. Issued certificates are attributed to
   `github:` plus the repository name (for example `github:acme/payments`) in the event log.
2. Alternatively, leave `self_authenticating` off (or use a process-level
   `attested_issuance` source), mint an API token scoped to `certs:attest`, and
   store it as a repository or organization secret. The scope is the point:
   the OIDC attestation names the workflow, and the token authorizes nothing
   but asking with a proof. A token scoped to `certs:issue` still works, and can
   also issue on its own: replace it.

## What the attestation binds

The issued SVID's identity comes from the verified repository, ref, and workflow
claims. On the server, `allowed_owner_ids` checks the signed `repository_owner_id`
and `allowed_repository_ids` checks the signed `repository_id`. Both apply within
the configured issuer's namespace. A repository ID follows the repository after
a transfer. Add an owner ID pin to restrict the permitted destination owners.
The Action also reads GitHub's event document and, before requesting OIDC,
refuses every pull request whose head is not this same repository: a fork, a
deleted fork and a head in another repository. It sends its credential only to
an `https://` URL (plain `http://` is accepted for `127.0.0.1`, `localhost` and
`[::1]` only).

For a source reporting `immutable_pin_required`, follow the
[CLI repair workflow](../../docs/cli.md#add-ids-to-an-existing-github-oidc-trust-source)
before resuming workflows.

## Reruns and idempotency

One certificate belongs to each GitHub-signed `run_id` and `run_attempt`, scoped
to the issuer, repository and trstctl tenant. A rerun with a new signed attempt
can generate a new key and receive a new certificate. Earlier certificates keep
their normal expiry; a rerun does not revoke them.

Within one attempt, the same public key and effective request recover the original
certificate. A different key, identity or effective lifetime returns HTTP409,
including under a different caller idempotency key. The Action's HTTP retry key
uses `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`; the server grants authority only
from the verified token's claims. Changing an environment variable cannot grant
another mint. Missing or noncanonical signed run/attempt claims are refused.

The Action preserves existing `key.pem` and `certificate.pem` files. Use a fresh
output directory for a new attempt. After an uncertain outcome, keep the key and
recover through the API with its same public key and effective request; generating
a replacement key within that attempt is refused. A refreshed OIDC token requires
a fresh HTTP idempotency key, while the signed-attempt fence still recovers the
same certificate. Each certificate's issuance event retains the run ID, attempt
and original verification time; raw OIDC tokens are not added to that evidence.

Keep the public issuance template and the signer's operation journal until the
certificate event is durable. If an unfinished mint loses its template, the
signer refuses changed signing input. Restore the original bookkeeping or start
a new signed attempt; changing retry keys cannot safely reconstruct that mint.

GitHub documents these signed coordinates in its
[OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

## Verify the released Action

Download these three assets from the same `v0.6.0` GitHub Release:

- `trstctl-github-action-v0.6.0.tar.gz`
- `SHA256SUMS`
- `trstctl-github-action.intoto.jsonl`

Verify the archive digest before inspecting or vendoring it:

```bash
sha256sum -c SHA256SUMS
tar -tzf trstctl-github-action-v0.6.0.tar.gz
```

The release workflow re-runs the full test suite at the exact tag, creates a
deterministic archive from `clients/github-action`, checks its digest, and
publishes SLSA provenance. For maximum pin stability after publication,
resolve `v0.6.0` to its full 40-character commit and use that commit in the
`uses:` line; GitHub accepts the same subdirectory syntax with a commit SHA.
