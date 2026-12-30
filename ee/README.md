# trstctl EE Fence

Commercial trstctl code lives under `ee/`.

Boundary rules:

- Core must not import `trstctl.com/trstctl/ee`, except from the tagged attach seams:
  `cmd/trstctl/ee_attach.go`, `cmd/trstctl-signer/ee_attach.go` and
  `cmd/trstctl-agent/ee_attach_hsm.go` (only in the agent image with a hardware token) and
  `cmd/trstctl-agent/ee_attach.go` (the agent's code for keys in a BIG-IP's HSM).
- Each seam must carry `//go:build !trstctl_core` and pair with a `*_core.go` twin under
  `//go:build trstctl_core`; the `licenseboundary` linter allowlists exactly these.
- The `trstctl_core` build uses the `*_core.go` twins and links zero `ee/` packages.

Multi-tenancy, the event spine, the crypto boundary, audit/export rights, and the license verifier stay in core.

## Certificate workflows in Free Core

`cmd/trstctl/attach_families.go` attaches these packages in every build.
Their migrations and event projections run in Core, including when replaying
history from an older deployment. Retain the tenant and permission checks.
Historical registrations and jobs alone cannot authorize recurring work.

- `internal/estate` combines [signed CBOMs](../docs/features/several-installations.md)
  from consenting installations. Network collection needs a schedule per site.
- `internal/adcsforests` handles [migration across forests](../docs/features/adcs-forest-migration.md).
  Each forest has its own read schedule. Move approvals are separate.
- `internal/cmdbsync` handles [continuous ServiceNow CMDB reconciliation](../docs/features/servicenow-sync.md).
  The worker checks independent approval for the current settings before it writes.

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
  `FeatureAuditCompliance` (`audit_compliance`). Plain signed export, checkpoint recovery, offline
  verification, and non-audit privacy retention remain core.

- `ee/enterpriseauth`: tenant SAML/LDAP verifiers and builders plus tenant SCIM
  parsing and provisioning handlers, attached under `FeatureEnterpriseSSO` (`enterprise_sso`),
  with Kerberos and NTLM sign-in and directory writeback.
  OIDC, shared sessions, auth hooks, `api.WithSCIM`, tenant isolation and route
  admission remain core. Provider operator authentication remains a separate plane.

- `ee/clusterfuzz`: isolated test-only bridge packages that let the stock
  ClusterFuzzLite Go helper compile external-package Enterprise fuzz targets
  without weakening the AN-9 core-to-EE import fence.
- `ee/federation`: cross-cluster DR import worker. Core keeps the checkpoint
  store interface and leader election; the tagged attach seam supplies the
  worker factory only when `FeatureHASupport` (`ha_support`) is licensed.
- `ee/kms`: the PKCS#11, YubiHSM, AWS KMS, Azure Key Vault and Google Cloud KMS
  drivers, and the signer key store's KMS wrap adapter. Core has no driver; the
  TPM stays in `internal/kms/tpm`.
- `ee/agenthsm`: an offline site's CA key in an HSM, linked only by the
  `trstctl-agent-pkcs11` image (build tag `trstctl_agent_hsm`).
- `ee/policyfleet`: one set of rules for several installations (`policy_fleet`):
  releases, staged rollout, the consent of each site, drift and exemptions. Core
  keeps the routes and their refusal, and the change sets that a site applies
  them with.
- `ee/managedkeys`: BYOK/HSM managed-key lifecycle. Core keeps only the API and
  server interfaces; the tagged attach seam supplies the implementation only
  when `FeatureBYOK` (`byok`) is licensed.
- `ee/tenantkek`: tenant domain KEK custody in the isolated signer. The signer
  keeps each tenant's domain KEK wrapped by an operator HSM AES key over PKCS#11
  and wraps and unwraps the tenant's data keys itself; core keeps the signer
  RPCs, the container format and the control plane's `pkcs11` wrapper kind, and
  the signer's tagged attach seam supplies the custody only when `FeatureBYOK`
  is licensed.
- `ee/appliancehsm`: renewal with keys made in the HSM of an F5 BIG-IP (`appliance_hsm`): the
  table of what F5 documents, the device work that a relay does, the record of each key and its
  removal. Core keeps the refusal to replace such a key with a software key.
- `ee/pamsearch`: search across session recordings (`pam_recording_search`). Core keeps the
  route, its refusal, and listing, opening, verifying, exporting and holding a recording.
- `ee/pamcases`: the investigation of privileged access as a case (`pam_cases`). Core
  keeps the routes and their refusal, the recordings with replay, export and legal
  hold, and the offline check of a case export.
- `ee/support`: what a support contract can give (`ha_support`). Core keeps the status that
  the console and the command line read, with everything that needs no contract.
- `ee/governance`: Enterprise compliance evidence packs, misuse detection and the
  governance-policy source. Core keeps audit export, privacy redaction/retention, OPA policy,
  approvals and the server/API seams; the tagged attach seam supplies compliance reports under
  `FeatureAuditCompliance` and misuse detection under `FeatureGovernance` (`governance`).
- `ee/provider`: Provider/MSP plane. Core keeps licensing and the HTTP handler
  seam; the tagged attach seam supplies tenant lifecycle, provider audit, tenant
  band enforcement, and consented break-glass only when `FeatureProviderPlane`
  (`provider_plane`) is licensed.
- `ee/psa`: a provider's connections to ticket and billing systems (`provider_plane`), one folder for each.
- `ee/rmm`: a provider's connections to monitoring systems (`provider_plane`), one folder for each.
- `ee/docsys`: a provider's connections to documentation systems (`provider_plane`), one folder for each.
- `ee/providerservices`: the deliveries, commands and registration of customers behind those connections.
  Core keeps the routes and their refusal, and the events and tables that a restore needs.
- `ee/providersettings`: reads and checks the settings of those connections.
- `ee/billing`: Provider metering, quota checks, and CSV/JSONL export. Core keeps
  only the inert `internal/usage` seam; the tagged attach seam installs the
  recorder and quota checker only when `FeatureMetering` (`metering`) is licensed.
- `ee/web`: the paid screens of the console (see above). The one console build
  includes them; a checkout without `ee/` builds the Core console.
- `ee/whitelabel`: Provider white-label branding. Core keeps only the
  `internal/branding` resolver seam; the tagged attach seam installs per-tenant
  design tokens, product name, custom-domain login mapping, and email branding
  only when `FeatureWhiteLabel` (`white_label`) is licensed.
- `ee/silo`: Provider siloed isolation. Core keeps only the `internal/tenancy`
  router vocabulary and pooled RLS substrate; the tagged attach seam installs
  schema/subject/object-prefix routing only when `FeatureSiloedIsolation`
  (`siloed_isolation`) is licensed.

Remediation is part of Core. The production server mounts incident and
remediation routes without a license; RBAC (`incidents:*` plus `certs:issue`
for replacement issuance), tenant isolation, policy and idempotency still apply.
The standalone credential-compromise workflow library lives in `internal/incident`;
the served workflows use the durable Core API and outbox implementations.
