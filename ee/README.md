# trstctl EE Fence

Commercial trstctl code lives under `ee/`.

Boundary rules:

- Core must not import `trstctl.com/trstctl/ee`, except from the tagged attach seams:
  `cmd/trstctl/ee_attach.go`, `cmd/trstctl-signer/ee_attach.go` and
  `cmd/trstctl-agent/ee_attach_hsm.go` (only in the agent image with a hardware token).
- Each seam must carry `//go:build !trstctl_core` and pair with a `*_core.go` twin under
  `//go:build trstctl_core`; the `licenseboundary` linter allowlists exactly these.
- The `trstctl_core` build uses the `*_core.go` twins and links zero `ee/` packages.

Multi-tenancy, the event spine, the crypto boundary, audit/export rights, and the license verifier stay in core.

## Paid features and their code

- `enterpriseauth`: tenant SAML, LDAP, Kerberos, NTLM and SCIM sign-in, provisioning and
  directory writeback (`enterprise_sso`).
- `auditcompliance`: audit anchoring and retention (`audit_compliance`).
- `federation`: cross-cluster federation and its peer cursors (`ha_support`).
- `support`: the catalog of contracted Enterprise support (`ha_support`).
- `pamsearch`: search across session recordings (`pam_recording_search`).

## What left this tree on 2026-09-20

The patent-pending families and PQC ship in the core under the Business Source License 1.1
and attach in every build through the untagged `cmd/trstctl/attach_families.go`,
`cmd/trstctl-signer/attach_families.go` and `cmd/trstctl-agent/cosign_attach.go`:

- PCAS: `internal/succession`, `internal/translog`, `internal/rpverify`, and
  `internal/pqcmigration` (which cites the PCAS mechanisms). Proof-Carrying Algorithm
  Succession is a patent-pending feature set: certctl LLC filed a US
  provisional application covering it in July 2026 and nothing has issued.
- AGID: `internal/agentid`.
- XREC: `internal/reconcile`.
- VDEC: `internal/decommission`.
- PQC: `internal/pqc` (the only package that imports the CIRCL PQC library),
  `internal/pqcruntime`, and `internal/kmip` (XREC depends on it; the KMIP server is free core and
  attaches in every build with no license check).
- `internal/proptest`: the deterministic pseudo-random source their property tests draw from.

PCAS operator and security documents live under `docs/`: succession, key custody,
threat model and ceremony. `ee/docs/claim-traceability.md` and its human-maintained
`claim-verification.json` sidecar remain here as patent-support material; their
location does not place the implemented features behind a commercial license.

## The paid screens of the console

`ee/web/src` holds the paid screens. The one console build includes them when this
folder is there, through `ee/web/src/index.ts`, and builds a complete Core console
without them when it is not. `web/README.md` says how to add a page or a panel.
What a customer needs to see, approve and end its provider's access stays in `web/src`.

## Packages (`ls ee/`)

- `ee/accessreviews`: recurring access reviews (`access_campaigns`): campaigns and rounds,
  reviewers by rule, delegation, reminders, exceptions, checked withdrawals and the signed result.
  A review that somebody starts by hand stays core.

- `ee/auditcompliance`: timestamp anchoring and retention execution, attached under
  `FeatureAuditCompliance`. Plain signed export, checkpoint recovery, offline
  verification, and non-audit privacy retention remain core.

- `ee/enterpriseauth`: tenant SAML/LDAP verifiers and builders plus tenant SCIM
  parsing and provisioning handlers, attached under `FeatureEnterpriseSSO`.
  OIDC, shared sessions, auth hooks, `api.WithSCIM`, tenant isolation and route
  admission remain core. Provider operator authentication remains a separate plane.

- `ee/cmdbsync`: keeps ServiceNow's configuration database up to date after every
  lifecycle change, attached under `FeatureCMDBSync`. The certificate export and the
  scheduled reading of owners remain core.

- `ee/clusterfuzz`: isolated test-only bridge packages that let the stock
  ClusterFuzzLite Go helper compile external-package Enterprise fuzz targets
  without weakening the AN-9 core-to-EE import fence.
- `ee/federation`: cross-cluster DR import worker. Core keeps the checkpoint
  store interface and leader election; the tagged attach seam supplies the
  worker factory only when `FeatureHASupport` is licensed.
- `ee/kms`: the PKCS#11, YubiHSM, AWS KMS, Azure Key Vault and Google Cloud KMS
  drivers, and the signer key store's KMS wrap adapter. Core has no driver; the
  TPM stays in `internal/kms/tpm`.
- `ee/agenthsm`: an offline site's CA key in an HSM, linked only by the
  `trstctl-agent-pkcs11` image (build tag `trstctl_agent_hsm`).
- `ee/policyfleet`: one set of rules for several installations (`policy_fleet`):
  releases, staged rollout, the consent of each site, drift and exemptions. Core
  keeps the routes and their refusal, and the change sets that a site applies
  them with.
- `ee/pamsearch`: search across session recordings. Core keeps the route, its
  refusal, and listing, opening, verifying, exporting and holding a recording.
- `ee/support`: the catalog of support tiers, response targets and services. Core
  keeps the status that the console and the command line read.
- `ee/managedkeys`: BYOK/HSM managed-key lifecycle. Core keeps only the API and
  server interfaces; the tagged attach seam supplies the implementation only
  when `FeatureBYOK` is licensed.
- `ee/tenantkek`: tenant domain KEK custody in the isolated signer. The signer
  keeps each tenant's domain KEK wrapped by an operator HSM AES key over PKCS#11
  and wraps and unwraps the tenant's data keys itself; core keeps the signer
  RPCs, the container format and the control plane's `pkcs11` wrapper kind, and
  the signer's tagged attach seam supplies the custody only when `FeatureBYOK`
  is licensed.
- `ee/estate`: one CBOM across several installations (`estate_cbom`): the register
  of installations, sharing by consent, the consolidated picture and its signed
  evidence. Core keeps the routes and their refusal, and verifies the evidence.
- `ee/pamsearch`: search across session recordings (`pam_recording_search`).
- `ee/pamcases`: the investigation of privileged access as a case (`pam_cases`). Core
  keeps the routes and their refusal, the recordings with replay, export and legal
  hold, and the offline check of a case export.
- `ee/support`: the contracted support catalog (`ha_support`).
- `ee/governance`: Enterprise compliance evidence packs and governance-policy
  source. Core keeps audit export, privacy redaction/retention, OPA policy, and
  the server/API seams; the tagged attach seam supplies compliance reports under
  `FeatureAuditCompliance` and policy overrides under `FeatureGovernance`.
- `ee/provider`: Provider/MSP plane. Core keeps licensing and the HTTP handler
  seam; the tagged attach seam supplies tenant lifecycle, provider audit, tenant
  band enforcement, and consented break-glass only when `FeatureProviderPlane` is
  licensed.
- `ee/billing`: Provider metering, quota checks, and CSV/JSONL export. Core keeps
  only the inert `internal/usage` seam; the tagged attach seam installs the
  recorder and quota checker only when `FeatureMetering` is licensed.
- `ee/web`: the paid screens of the console (see above). The one console build
  includes them; a checkout without `ee/` builds the Core console.
- `ee/whitelabel`: Provider white-label branding. Core keeps only the
  `internal/branding` resolver seam; the tagged attach seam installs per-tenant
  design tokens, product name, custom-domain login mapping, and email branding
  only when `FeatureWhiteLabel` is licensed.
- `ee/silo`: Provider siloed isolation. Core keeps only the `internal/tenancy`
  router vocabulary and pooled RLS substrate; the tagged attach seam installs
  schema/subject/object-prefix routing only when `FeatureSiloedIsolation` is
  licensed.

Remediation is part of Core. The production server mounts incident and
remediation routes without a license; RBAC (`incidents:*` plus `certs:issue`
for replacement issuance), tenant isolation, policy and idempotency still apply.
The standalone credential-compromise workflow library lives in `internal/incident`;
the served workflows use the durable Core API and outbox implementations.
