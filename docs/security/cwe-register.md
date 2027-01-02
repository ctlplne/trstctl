<!-- GENERATED FILE — do not edit by hand.
     Regenerate: scripts/ci/gen-cwe-docs.py
     CI verifies freshness with --check. -->

# CWE register

Every triaged weakness finding in this repository: what was fixed (with the
guard that fails if the weakness returns) and every accepted or
false-positive verdict, harvested from the `#nosec G### -- reason` waivers
in the source itself. A waiver with no rule id or no reason fails the
generator, so a blanket suppression cannot exist in the tree.

The scan scope includes `clients cmd deploy docs internal scripts tools`
and `ee/`, which runs through the separate EE lint ratchet. The table below
records configured detectors and their known limits. It does not establish
that a scan completed on the current candidate. CI declares CodeQL
`security-extended`; exact-commit results require separate evidence. Local
golangci-lint results do not replace that evidence.

## Detectors wired into CI

| Detector | Coverage | Wired at |
|---|---|---|
| CodeQL `security-extended` | the broadest CWE query set; push, PR, and weekly | `.github/workflows/codeql.yml` |
| gosec (in golangci-lint) | Core and EE Go analysis; pinned integration disables G407, filters generated-file findings and discards internal analyzer logs. Standalone analysis and independent review must account for those limits. Inline waivers are listed below; configured coverage is not current scan proof | `.golangci.yml via make lint and ee-lint-ratchet` |
| govulncheck | reachability-aware dependency vulnerabilities | `make vuln + the govulncheck CI job` |
| gitleaks | committed secrets (CWE-798) | `.github/workflows/security.yml` |
| Trivy | container image and native-binary CVEs | `.github/workflows/security.yml` |
| ClusterFuzzLite + TestEveryUntrustedParserIsFuzzed | memory/parsing classes on untrusted input | `repo fuzz targets` |
| trstctllint (9 analyzers) | architecture classes: tenant scoping (CWE-639-shaped), key material in strings (CWE-316-shaped), SSRF/exec surfaces (CWE-918/CWE-78), certificate-verification bypass (CWE-295), crypto boundary, idempotency, event sourcing, editions fence | `tools/trstctllint via make lint` |
| npm audit surfaces + license audits | console and SDK-generator dependency advisories | `scripts/ci/npm-audit-dependency-surfaces.sh` |

## Fixed, each with a guard

| CWE | Where | What was fixed | Guard that fails if it returns |
|---|---|---|---|
| CWE-863 | `internal/crypto/intune_challenge.go` | Intune SCEP challenge validation now requires a named CSR subject and an exact match for every authorized DNS and email SAN while refusing SAN forms absent from the signed claim. | TestIntuneChallengeBindsCompleteCSRIdentity (internal/mdm/challenge/intune_challenge_test.go) |
| CWE-863 | `internal/protocols/acme/device_attest.go` | TPM ACME challenge validation now matches the verified attestation certificate to an exact DNS name in the selected tenant profile before accepting the device proof. | TestDeviceAttestTPMRequiresCertificateNameBinding and TestDeviceAttestTPMUsesSelectedOrderProfile (internal/protocols/acme/device_attest_internal_test.go) |
| CWE-400 | `internal/agent/k8s/informer.go` | Kubernetes collection reads now detect bounded-response overflow, restart with a smaller consistent page, and use metadata-only continuation to identify a single oversized resource while other resources still reconcile. The controller reports a per-resource failure and an incomplete collection posture. | TestListReducesPageSizeUntilSnapshotFits, TestListRestartsSnapshotAfterLaterPageNeedsSmallerLimit, TestListKeepsOtherResourcesWhenOneNeedsMetadataOnlyRead, and TestControllerPostureReportsIssuerInformerFailure (internal/agent/k8s/client_page_bound_test.go) |
| CWE-400 | `internal/notify/email/email.go` | Native SMTP delivery could remain blocked after the notification dispatch deadline. The complete exchange now shares a bounded socket deadline, and context cancellation closes the connection, releasing the worker even when a relay withholds its greeting or DATA acknowledgment. | TestSMTPGreetingHonorsCancellation and TestSMTPProductionExchangeAndDataDeadline (internal/notify/email/smtp_deadline_test.go) |
| CWE-863 | `internal/api/endpoint_binding_execution.go` | Endpoint enrollment and direct destination deployment could queue certificate issuance without the ordinary issuance permission, policy, dual-control and profile checks. Both now share the identity issuance gate and retain the exact profile binding through host-agent handoff. | TestEndpointEnrollmentHonorsIssuanceAuthority (internal/server/endpoint_binding_authority_served_test.go) |
| CWE-367 | `internal/orchestrator/endpoint_binding.go` | Endpoint metadata changes do not increment the lifecycle version. Reviewed identity snapshots now participate in approval evidence and are compared under the identity row lock before issuance, preventing policy-time binding changes from authorizing different work. | TestEndpointEnrollmentHonorsIssuanceAuthority/endpoint_enrollment/identity_changed_during_policy and target_deploy/identity_changed_during_policy (internal/server/endpoint_binding_authority_served_test.go) |
| CWE-494 | `internal/server/bundled_pg.go` | Bundled PostgreSQL could execute a cold download before its committed archive checksum was checked, or reuse unrelated extracted binaries. Startup now requires independent archive authentication and fresh private extraction before execution. | TestBundledPostgresRejectsUnrelatedExtractedCache and TestBundledPostgresAuthenticatedFixtureReachesInitializerAndCleansUp (internal/server/bundled_pg_start_test.go) + TestVerifiedStartAuthenticatesColdArchiveBeforeInit (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-22 | `third_party/embedded-postgres/verified_binary.go` | The served loader uses rooted extraction into a fresh private directory and rejects traversal, escaping links, special files and duplicate entries. Legacy NewDatabase callers remain a separate unresolved scope. | TestVerifiedExtractionRejectsUnsafePathsLinksAndTypes (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-400 | `third_party/embedded-postgres/verified_binary.go` | Served archive acquisition and extraction now bound compressed bytes, XZ dictionary memory, the raw expanded stream including hidden TAR metadata, individual files and visible entries. | TestVerifiedExtractionBoundsHiddenMetadataAndDictionary and TestVerifiedDownloadClosesBodiesAndBoundsResponses (third_party/embedded-postgres/verified_acquisition_test.go) |
| CWE-362 | `third_party/embedded-postgres/verified_binary.go` | Served cache publication no longer depends on a process-local mutex. Atomic create-if-absent publication validates the winning archive bytes; private extracted trees are published only after complete validation. | TestVerifiedPublicationCrossProcess (third_party/embedded-postgres/verified_acquisition_test.go) + TestVerifiedPreparationConcurrencyUsesDistinctTrees (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-252 | `Makefile` | Formatting enumeration, gofmt, temporary-file creation and architecture-analyzer build errors could be hidden by later successful commands. The lint gate now stops on each prerequisite failure. | TestMakeLintStopsOnToolFailure (docs/lint_failure_test.go) |
| CWE-754 | `scripts/ci/ee-lint-ratchet.py` | EE lint counted text findings without checking scanner completion. It now requires a complete, uncapped six-linter JSON report and a matching native exit status; malformed reports, tool errors and timeouts fail without changing the baseline. | TestEELintRejectsIncompleteScans and TestMakeLintStopsOnToolFailure/python-deadline-retains-output (docs/lint_failure_test.go) |
| CWE-772 | `scripts/ci/ee-lint-ratchet.py` | The scanner timeout killed only the direct child. EE lint now bounds live output and terminates the owned scanner process group on timeout, SIGINT, SIGTERM, or a leader exit that leaves descendants. | TestEELintScannerSupervision (docs/lint_supervision_test.go) |
| CWE-287 | `internal/server/workload_identity.go` | Automatic workload identities omitted the authenticated tenant under a shared CA. Versioned names now bind tenant, route, verified method and broker agent; approval recovery checks the signed tenant and method. | TestServedWorkloadIdentitiesAreTenantIsolated and TestServedEphemeralIdentitiesAndApprovalsAreTenantIsolated (internal/server/workload_identity_tenant_test.go) + TestApprovalBindingDecodesScopedSubjectWithoutChangingAuthority (internal/ephemeral/approval_test.go) |
| CWE-639 | `internal/signing/ownership.go` | An approved tenant CA import could claim a platform, custody, or neighboring tenant's unclaimed signer handle. The signer now seals the owner and importable CA class, and import checks that seal before binding an authority. | TestV5L1TenantAdminBindsUnclaimedSignerHandlesAcrossTenants (internal/server/v5_l1_verify_served_test.go) + TestCR011TenantCAOwnershipSurvivesSignerRestart (internal/signing/ownership_test.go) |
| CWE-863 | `internal/crypto/workload_namespace.go` | Ordinary CSR profiles and manual Workload API registrations could claim automatic workload names. Both now refuse the reserved /_trstctl namespace, including alias attempts. | TestLeafProfilesCannotMintReservedWorkloadIdentities (internal/crypto/workload_namespace_test.go) + TestRegistrationCannotClaimAutomaticWorkloadNamespace (internal/protocols/spiffe/workload_namespace_test.go) |
| CWE-863 | `internal/crypto/leafca.go` | LeafProfile.ExtraExtensions could overwrite a checked SAN or another core certificate policy field. The shared classical/opaque profile gate now rejects those parsed OIDs before signing; non-core extensions remain supported. | TestLeafProfileExtraExtensionsCannotOverrideIdentityPolicy (internal/crypto/workload_namespace_test.go) |
| CWE-190 | `internal/crypto/seal/seal.go` | Seal accepted a wrapped DEK larger than the v1 container's 2-byte length prefix and silently mis-framed it; now refused with ErrFormat. | TestSealRefusesOversizedWrappedDEK (internal/crypto/seal/bounds_guard_test.go) |
| CWE-295 | `internal/crypto/mtls/mtls.go` | Pinned TLS configs enforced the key pin only in VerifyPeerCertificate, which resumed sessions skip, so a session ticket could outlive a pin rotation; pinned listeners now disable tickets and re-verify the pin in VerifyConnection. | TestPinnedConfigsEnforcePinOnResumedSessions (internal/crypto/mtls/resumption_pin_test.go) |
| CWE-79 | `internal/secretstore/access.go` | The secret-store access API returned secret bytes with no declared content type, inviting browsers to sniff them into a renderable type; every response now declares Content-Type and X-Content-Type-Options: nosniff. | TestAPIResponsesDeclareContentTypeAndNosniff (internal/secretstore/access_headers_test.go) |
| CWE-295 | `tools/trstctllint/tlsverify` | Class guard, not an instance fix: the ninth trstctllint analyzer forbids InsecureSkipVerify outside the tlsprobe discovery prober and _test.go files (the loopback liveness probe pins the served certificate), so the class cannot reappear anywhere in shipped code. | TestTLSVerify fixtures (tools/trstctllint/tlsverify) + the repo-wide linter selftest |
| CWE-693 | `internal/dynsecret/active_directory.go` | An unrelated failed AD sign-in no longer blocks an administrator from rotating a managed password. Every successor proof reads the effective lockout threshold on the same pinned DC and refuses a bind at the safety margin; locked and disabled accounts remain refused. | TestCR009AdministrativeResetAndProofUseSeparateLockoutRules (internal/dynsecret/active_directory_cr009_test.go) + TestNativeADPreparedResetAfterBadBindCR009 (internal/dynsecret/active_directory_reset_native_lab_test.go) + TestServedADAccountRotationA263 (internal/server/pam_ad_rotation_served_test.go) |
| CWE-362 | `internal/projections/dynamic_secret_lifecycle.go` | Retained distinct-key revocation requests for one issued lease keep only the first provider effect; later valid requests are skipped during shared projection replay. Recovery selects the first retained intent, so a second tenant's projection continues. | TestCR343DistinctKeyRevocationHistoryDoesNotWedgeOtherTenants (internal/projections/dynamic_secret_cr343_test.go) + TestCR343RecoveryChoosesFirstRetainedRevokeIntent (internal/server/cr343_history_served_test.go) + TestCR343RetainedSecondRevokeDoesNotBlockCrossTenantCatchup (internal/server/cr343_history_served_test.go) |

## Waivers (accepted or false-positive, in-source, reasoned)

4581 annotated sites across 38 rules. Each row is
generated from the `#nosec` comment at that exact line; edit the source,
not this file.

### G101 — CWE-798 Use of hardcoded credentials (1071 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/bootstrap_token_test.go:108` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `cmd/trstctl/admin_key_backup_test.go:151` | synthetic passphrase of this test (CWE-798) |
| `cmd/trstctl/enterprise_auth_lapse_served_test.go:122` | fabricated test credential (CWE-798) |
| `cmd/trstctl/main_test.go:660` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `cmd/trstctl/reconcile_cloudkms_mapping_test.go:15` | credential file paths only, no credential value (CWE-798) |
| `cmd/trstctl/reconcile_gcp_azure_kms_mapping_test.go:15` | credential file paths only, no credential value (CWE-798) |
| `cmd/trstctl/reconcile_gcp_azure_kms_mapping_test.go:18` | credential file paths only, no credential value (CWE-798) |
| `cmd/trstctl/source_preflight_test.go:109` | the example address of this test, for no real server (CWE-798) |
| `deploy/demo/demo_test.go:334` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/demo/demo_test.go:486` | fixture paths name files; no credential value is embedded. |
| `deploy/demo/demo_test.go:2059` | env: reference names mapped to integration kinds; no credential value (CWE-798) |
| `deploy/deploycheck_test.go:1603` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/deploycheck_test.go:1605` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/deploycheck_test.go:1625` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/docker/dist_test.go:494` | names are non-secret evaluation OIDC configuration keys (CWE-798) |
| `deploy/elastic/content_test.go:94` | a test batch naming an env: reference, not a credential (CWE-798) |
| `deploy/helm/agentchannel_test.go:327` | Kubernetes Secret object and key names, not credentials (CWE-798) |
| `deploy/helm/agentchannel_test.go:329` | Kubernetes Secret object and key names, not credentials (CWE-798) |
| `deploy/helm/agentchannel_test.go:372` | Kubernetes Secret object name, not a credential (CWE-798) |
| `deploy/helm/helm_test.go:165` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:610` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:833` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:842` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:858` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:922` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:962` | the value is the name of a Kubernetes Secret object, not a credential (CWE-798) |
| `deploy/helm/helm_test.go:996` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1010` | the value is the name of a Kubernetes Secret object, not a credential (CWE-798) |
| `deploy/helm/helm_test.go:1149` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1269` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1373` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1395` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1402` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1406` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1767` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1802` | fabricated credential tests URL-secret rejection (CWE-798) |
| `deploy/helm/helm_test.go:1817` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1818` | fixture names the Secret, never embeds a credential (CWE-798) |
| `deploy/helm/helm_test.go:1819` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `deploy/helm/helm_test.go:1824` | Kubernetes Secret object and key names, not credentials (CWE-798) |
| `deploy/helm/settings_test.go:50` | the name of a Kubernetes Secret object; no credential value present (CWE-798) |
| `deploy/helm/settings_test.go:194` | the name of a Kubernetes Secret object; no credential value present (CWE-798) |
| `deploy/helm/settings_test.go:198` | the name of a Kubernetes Secret object; no credential value present (CWE-798) |
| `deploy/kubernetes/manifests_test.go:621` | a documented command line, no credential (CWE-798) |
| `deploy/n0076_signer_binding_test.go:122` | placeholder values for stub tools, no credential (CWE-798) |
| `ee/auditcompliance/report_dispatch_served_test.go:45` | fabricated fixture reference; no value is real (CWE-798) |
| `ee/docsys/hudu/hudu_test.go:18` | a test-only value (CWE-798) |
| `ee/docsys/itglue/itglue_test.go:18` | a test-only value (CWE-798) |
| `ee/enterpriseauth/auth_kerberos_served_test.go:34` | fabricated fixture credential; the keytab is minted in-process (CWE-798) |
| `ee/enterpriseauth/cr1003_scim_nul_served_test.go:27` | fabricated fixture credential/identifier |
| `ee/enterpriseauth/cr831_scim_scope_served_test.go:25` | fabricated test credential (CWE-798) |
| `ee/enterpriseauth/cr831_scim_scope_served_test.go:92` | fabricated test credential (CWE-798) |
| `ee/enterpriseauth/cr831_scim_scope_served_test.go:139` | fabricated test credential (CWE-798) |
| `ee/enterpriseauth/scim_bulk_served_test.go:34` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `ee/enterpriseauth/scim_custom_roles_served_test.go:123` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `ee/enterpriseauth/scim_custom_roles_served_test.go:216` | fabricated fixture credentials (CWE-798) |
| `ee/enterpriseauth/scim_deleted_user_served_test.go:22` | fabricated test credential (CWE-798) |
| `ee/enterpriseauth/scim_group_lock_c0212_test.go:19` | fabricated fixture credential (CWE-798) |
| `ee/enterpriseauth/scim_lapse_served_test.go:23` | fabricated test credential (CWE-798) |
| `ee/enterpriseauth/scim_served_test.go:34` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `ee/enterpriseauth/scim_subject_binding_served_test.go:38` | fabricated local fixture, not a credential (CWE-798) |
| `ee/enterpriseauth/scim_two_people_served_test.go:19` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `ee/enterpriseauth/scim_writeback_private_test.go:50` | fabricated fixture credential (CWE-798) |
| `ee/enterpriseauth/scim_writeback_rotation_served_test.go:34` | fabricated fixture credential (CWE-798) |
| `ee/enterpriseauth/scim_writeback_rotation_served_test.go:35` | fabricated fixture credentials (CWE-798) |
| `ee/enterpriseauth/scim_writeback_served_test.go:137` | fabricated fixture credential (CWE-798) |
| `ee/enterpriseauth/scim_writeback_served_test.go:138` | fabricated fixture credential (CWE-798) |
| `ee/governance/misuse/misuse.go:44` | a rule name, not a credential (CWE-798) |
| `ee/governance/misuse/misuse.go:45` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `ee/kms/gcpkms/gcpkms_test.go:23` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `ee/kms/wrapadapter/aws_chain_test.go:23` | a stand-in fixture value, not a credential (CWE-798) |
| `ee/kms/wrapadapter/aws_chain_test.go:24` | a stand-in fixture value, not a credential (CWE-798) |
| `ee/kms/wrapadapter/aws_chain_test.go:25` | a stand-in fixture value, not a credential (CWE-798) |
| `ee/kms/wrapadapter/aws_chain_test.go:229` | a credential source name, not a credential (CWE-798) |
| `ee/managedkeys/signerwiring/gcp_workload_test.go:46` | a stand-in fixture value, not a credential (CWE-798) |
| `ee/provider/aud58_test.go:192` | deterministic non-deployable test bearer exercises hashing/authentication (CWE-798). |
| `ee/provider/aud59_test.go:22` | deterministic non-deployable test bearer (CWE-798). |
| `ee/provider/aud60_test.go:16` | deterministic non-deployable test bearer (CWE-798). |
| `ee/provider/custom_roles_test.go:91` | deterministic non-deployable test bearer exercises hashing/authentication (CWE-798). |
| `ee/provider/scim_bulk_test.go:27` | deterministic non-deployable test bearer (CWE-798). |
| `ee/provider/scim_fuzz_test.go:30` | deterministic non-deployable fuzz authenticator (CWE-798). |
| `ee/provider/scim_groups_test.go:36` | deterministic non-deployable test bearer exercises hashing/authentication (CWE-798). |
| `ee/provider/scim_lapse_test.go:20` | deterministic non-deployable test bearer (CWE-798). |
| `ee/providerservices/billing_gradient_served_test.go:111` | a test-only value (CWE-798) |
| `ee/providerservices/billing_halopsa_served_test.go:37` | a test-only value (CWE-798) |
| `ee/providerservices/billing_pax8_served_test.go:24` | test-only values (CWE-798) |
| `ee/providerservices/billing_syncro_served_test.go:37` | a test-only value (CWE-798) |
| `ee/providerservices/doc_hudu_served_test.go:21` | a test-only value (CWE-798) |
| `ee/providerservices/doc_itglue_served_test.go:55` | a test-only value (CWE-798) |
| `ee/providerservices/rmm_automate_served_test.go:28` | a test-only value (CWE-798) |
| `ee/providerservices/rmm_datto_served_test.go:67` | test-only values (CWE-798) |
| `ee/providerservices/rmm_kaseya_served_test.go:25` | test-only values (CWE-798) |
| `ee/providerservices/rmm_ncentral_served_test.go:22` | a test-only value (CWE-798) |
| `ee/providerservices/rmm_ninjaone_served_test.go:36` | test-only values (CWE-798) |
| `ee/providersettings/billing_sync_test.go:18` | file: and env: references to test-only values (CWE-798) |
| `ee/providersettings/billing_sync_test.go:75` | env: and file: references to test-only values (CWE-798) |
| `ee/providersettings/billing_sync_test.go:124` | file: and env: references to test-only values (CWE-798) |
| `ee/providersettings/billing_sync_test.go:176` | a file: reference to a test-only value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:224` | an env: reference to a test-only value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:270` | an env: reference to a test-only value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:313` | a file: reference to a test-only value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:363` | a file: reference to a test-only value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:408` | env: references, not values (CWE-798) |
| `ee/providersettings/billing_sync_test.go:455` | a file: reference, not a value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:497` | an env: reference, not a value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:539` | an env: reference, not a value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:583` | an env: reference, not a value (CWE-798) |
| `ee/providersettings/billing_sync_test.go:631` | an env: reference, not a value (CWE-798) |
| `ee/psa/gradient/gradient_test.go:18` | a test-only value (CWE-798) |
| `ee/psa/halopsa/halopsa_test.go:21` | a test-only value, with characters a form must escape (CWE-798) |
| `ee/psa/pax8/pax8_test.go:20` | a test-only value with characters JSON must escape (CWE-798) |
| `ee/psa/syncro/syncro_test.go:19` | a test-only value (CWE-798) |
| `ee/rmm/automate/automate_test.go:19` | a test-only value with characters JSON must escape (CWE-798) |
| `ee/rmm/datto/datto_test.go:19` | a test-only value with characters JSON and forms must escape (CWE-798) |
| `ee/rmm/kaseya/kaseya_test.go:19` | a test-only value with characters JSON must escape (CWE-798) |
| `ee/rmm/ncentral/ncentral_test.go:17` | a test-only value with characters JSON must escape (CWE-798) |
| `ee/rmm/ninjaone/ninjaone_test.go:19` | a test-only value with characters JSON and forms must escape (CWE-798) |
| `internal/accessrules/risk.go:24` | a risk category's name matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/accessrules/risk.go:32` | a risk category's name matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/agent/accessgateway/browser_tunnel_cr037_test.go:177` | non-secret local upstream fixture for CR-037 (CWE-352) |
| `internal/agent/accessgateway/browser_tunnel_cr037_test.go:178` | non-secret local upstream fixture for CR-037 (CWE-352) |
| `internal/agent/accessgateway/browser_tunnel_cr037_test.go:180` | non-secret local upstream fixture for CR-037 (CWE-352) |
| `internal/agent/csisecrets/driver.go:65` | the kubelet's request key name, not a credential (CWE-798) |
| `internal/agent/csisecrets/driver_test.go:458` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/agent/discovery/keystore.go:48` | the published Java keystore default, tried as a default; not a credential of this deployment (CWE-798) |
| `internal/agent/discovery/keystore_jceks_test.go:18` | fixture file paths, not credentials (CWE-798) |
| `internal/agent/discovery/kubernetes.go:90` | metadata key naming the Kubernetes Secret a public certificate was found in; no credential value present (CWE-798) |
| `internal/agent/k8s/client.go:32` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/agent/k8s/secret.go:34` | an annotation name, not a credential (CWE-798) |
| `internal/agent/k8s/token_refused_internal_test.go:27` | synthetic token of this test (CWE-798) |
| `internal/agent/k8s/token_refused_internal_test.go:28` | synthetic token of this test (CWE-798) |
| `internal/agent/k8s/token_refused_internal_test.go:29` | the name of a Secret, not its value (CWE-798) |
| `internal/agent/relay/c0445_credential_destination_test.go:24` | a reference name (CWE-798) |
| `internal/agent/relay/deploy_failure_log_keep_test.go:34` | a canary the log must not keep, not a credential (CWE-798) |
| `internal/agent/relay/deploy_failure_log_keep_test.go:42` | "password_ref" is a reference NAME, not a credential (CWE-798) |
| `internal/agent/relay/deploy_failure_log_test.go:35` | "password_ref" is a reference NAME the test asserts on, not a credential (CWE-798) |
| `internal/agent/relay/hostdryrun_internal_test.go:72` | KeystorePasswordRef is a secret-store locator, not credential material (CWE-798). |
| `internal/agent/relay/legacy_rollback_test.go:36` | a secret:// reference name, not a credential (CWE-798) |
| `internal/agent/relay/mdm_jamf_client_test.go:20` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/mdm_jamf_client_test.go:21` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/mdm_jamf_mobile_test.go:23` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/mdm_jamf_mobile_test.go:24` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/mdmcheckin_test.go:26` | credential reference (secret store pointer), no credential value present (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:26` | credential reference (secret store pointer), no credential value present (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:162` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:163` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:229` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:230` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/mdmsync_test.go:231` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/plugin_call_test.go:65` | a reference name (CWE-798) |
| `internal/agent/relay/plugin_redaction_c0261_test.go:30` | a reference name (CWE-798) |
| `internal/agent/relay/readback_families_test.go:40` | a credential reference name, not a credential (CWE-798) |
| `internal/agent/relay/readback_families_test.go:48` | a credential reference name, not a credential (CWE-798) |
| `internal/agent/relay/readback_families_test.go:54` | a credential reference name, not a credential (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:77` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:100` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:120` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:139` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:158` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:178` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:197` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:218` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:241` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:260` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:333` | a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798) |
| `internal/agent/relay/relay_appliance_e2e_test.go:371` | credential REFERENCE NAMES, not credentials: the relay looks values up in redeemed material by these keys (CWE-798) |
| `internal/agent/relay/relay_test.go:307` | "password_ref" is a reference NAME the test asserts on, not a credential (CWE-798) |
| `internal/agent/relay/relay_test.go:349` | "password_ref" is a reference NAME the test asserts on, not a credential (CWE-798) |
| `internal/agent/relay/relay_test.go:514` | reference NAME, not a credential (CWE-798) |
| `internal/agent/relay/relay_test.go:573` | reference NAME (CWE-798) |
| `internal/agent/relay/revocation_ldap_failure_test.go:59` | a non-secret secret:// reference fixture, not secret material (CWE-798). |
| `internal/agent/relay/revocation_ldap_test.go:77` | a non-secret secret:// reference fixture, not secret material (CWE-798). |
| `internal/agent/relay/revocation_ldap_test.go:146` | a non-secret secret:// reference fixture, not secret material (CWE-798). |
| `internal/agent/relay/rightsize_job.go:49` | a credential REFERENCE NAME, not a credential (CWE-798) |
| `internal/agent/relay/takedown_test.go:80` | a secret:// reference name, not a credential (CWE-798) |
| `internal/agent/relay/ticketnote_test.go:22` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/ticketnote_test.go:23` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/ticketnote_test.go:87` | credential reference, no credential value present (CWE-798) |
| `internal/agent/relay/ticketnote_test.go:88` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/agent/relay/ticketsync_test.go:66` | TokenRef is a non-secret locator in a deterministic test fixture (CWE-798). |
| `internal/agent/secretrender/secretrender_test.go:126` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/agent/transport/agentservice.go:1156` | an RPC method name, not a credential. The material this |
| `internal/agent/transport/agentservice.go:1163` | an RPC method name. This call carries a CSR up and returns |
| `internal/agent/transport/receipt.go:235` | an operator-facing refusal phrase matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/agent/transport/receipt.go:344` | an operator-facing refusal phrase matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/agent/transport/receipt_custody_test.go:15` | the credential fingerprint is public fixture metadata, not a credential (CWE-798). |
| `internal/aimodel/paths_test.go:22` | AWS's documented example (CWE-798) |
| `internal/aimodel/paths_test.go:46` | fabricated shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:39` | fixture: AWS's documented example key id; the redactor must catch it (CWE-798) |
| `internal/aimodel/redactor_test.go:69` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:82` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:87` | fixture: fabricated DSN password; the redactor must catch it (CWE-798) |
| `internal/aimodel/redactor_test.go:92` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:97` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:102` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:107` | fixture: fabricated PEM fragment; the redactor must catch it (CWE-798) |
| `internal/aimodel/redactor_test.go:112` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:157` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/aimodel/redactor_test.go:162` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/access_bundles.go:1108` | environment variable names and placeholder launch lines; no credential value present (CWE-798) |
| `internal/api/acm_target_name_test.go:23` | a test key id and a secret reference, no credential value (CWE-798) |
| `internal/api/acm_target_name_test.go:40` | a test key id and a secret reference, no credential value (CWE-798) |
| `internal/api/acm_target_name_test.go:52` | a test key id and a secret reference, no credential value (CWE-798) |
| `internal/api/acme_dns01.go:675` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/agents.go:67` | source-kind label naming where key material was located; no credential value present (CWE-798) |
| `internal/api/aisurface_contract_test.go:183` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/cloud_footprint.go:27` | a kind name, not a credential (CWE-798) |
| `internal/api/compliance_report_dispatch_test.go:17` | fabricated fixture reference; no value is real (CWE-798) |
| `internal/api/decoy_kubernetes.go:43` | a Kubernetes user name, not a credential (CWE-798) |
| `internal/api/discovery_hidden_config_test.go:13` | names of references, none is a credential (CWE-798) |
| `internal/api/discovery_secret_move.go:32` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/dynamic_secret_preview.go:20` | public MAC domain, not a credential |
| `internal/api/governing_ways_test.go:86` | names of operations and plain words, no credential (CWE-798) |
| `internal/api/host_token_guard.go:17` | names of operations and plain words, no credential (CWE-798) |
| `internal/api/idempotency_binding_test.go:23` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:13` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:20` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:29` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:30` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:31` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/itsm_test.go:65` | reference names only; no credential value (CWE-798) |
| `internal/api/itsm_test.go:78` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/managedkeys_test.go:225` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/mcp_asked.go:43` | the words a reviewer is told why an argument is hidden, not a credential (CWE-798) |
| `internal/api/mcp_asked.go:45` | the words a reviewer is told why an argument is hidden, not a credential (CWE-798) |
| `internal/api/mcp_asked.go:107` | names of arguments with why each is no secret, not credentials (CWE-798) |
| `internal/api/mcp_change_facts_test.go:144` | fictitious values that exercise the rule (CWE-798) |
| `internal/api/nhi_inventory.go:327` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/notifications.go:1065` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/notifications.go:1623` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/notifications_helpers_test.go:100` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/api/openapi.go:358` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/provider_work.go:303` | names of operations and plain words, no credential (CWE-798) |
| `internal/api/record_revision.go:119` | names of operations with a reason in words, not credentials (CWE-798) |
| `internal/api/secret_reference_scope_test.go:27` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/api/secret_scan_hooks_od3_test.go:26` | fabricated fixture signing token (CWE-798) |
| `internal/api/secret_scan_known_decoy_test.go:18` | fabricated decoy fixture; no value is real (CWE-798) |
| `internal/api/secrets_posture.go:1238` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_posture.go:1386` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_scanning.go:58` | public MAC domain label, not a credential |
| `internal/api/secrets_scanning.go:800` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_scanning.go:824` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_scanning.go:898` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_scanning.go:908` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/api/secrets_scanning.go:918` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/audit/audit_test.go:275` | deliberately toxic non-routable fixture proves redaction (CWE-798). |
| `internal/audit/audit_test.go:307` | deliberately toxic fixture proves retained-prefix redaction (CWE-798). |
| `internal/audit/secret_value_view.go:70` | an event type name, not a credential (CWE-798) |
| `internal/auditsink/failure.go:17` | a code that is shown to people, no credential (CWE-798) |
| `internal/auth/oidc_client_secret.go:15` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/authmethod/aws_iam_http_test.go:17` | fabricated signed-request fixture (CWE-798) |
| `internal/authmethod/aws_iam_http_test.go:38` | fabricated signed-request fixture (CWE-798) |
| `internal/authmethod/aws_iam_http_test.go:64` | fabricated signed-request fixture (CWE-798) |
| `internal/broker/issuanceprecondition_test.go:48` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/ca/ejbca/ejbcafake/ejbcafake.go:28` | test-support package compiled only into test binaries (CWE-798) |
| `internal/ca/letsencrypt/acmefake/acmefake.go:32` | fabricated fixture challenge token in a test double; no value is real (CWE-798) |
| `internal/ca/smallstep/stock_test.go:27` | the password of a throwaway CA in a test container (CWE-798) |
| `internal/ca/venafi/venafifake/venafifake.go:25` | test-support package compiled only into test binaries (CWE-798) |
| `internal/cbom/coverage/envelope.go:38` | an asset-class identifier matching the credential-name heuristic; no credential value (CWE-798) |
| `internal/cbom/coverage/envelope.go:57` | precondition identifier matching the credential-name heuristic; no credential value (CWE-798) |
| `internal/cbom/coverage/envelope.go:60` | precondition identifier matching the credential-name heuristic; no credential value (CWE-798) |
| `internal/cbom/coverage/envelope.go:61` | precondition identifier matching the credential-name heuristic; no credential value (CWE-798) |
| `internal/cli/access_agent_test.go:22` | a fake run token the test's fake control plane expects (CWE-798) |
| `internal/cli/agent_delegation_command_test.go:14` | API route names are public identifiers, not credential values (CWE-798) |
| `internal/cli/c0391_token_file_test.go:14` | fixed test value, not a credential (CWE-798) |
| `internal/cli/c0391_token_file_test.go:15` | fixed test value, not a credential (CWE-798) |
| `internal/cli/ci_templates_test.go:118` | a stand-in's test token, not a credential (CWE-798) |
| `internal/cli/request_bodies.go:175` | the name of a variable in a printed example, no credential (CWE-798) |
| `internal/cloudauth/aws_credential_chain.go:31` | a link-local endpoint address, not a credential (CWE-798) |
| `internal/cloudauth/aws_credential_chain_test.go:28` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/cloudauth/aws_credential_chain_test.go:29` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/cloudauth/aws_credential_chain_test.go:30` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/cloudauth/aws_credential_chain_test.go:31` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/cloudauth/azure.go:19` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/cloudauth/gcp.go:22` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/cloudauth/gcp.go:23` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/cloudauth/gcp.go:24` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/cloudauth/gcp_token_source_test.go:53` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/config/ai_test.go:91` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/audit_test.go:31` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/audit_test.go:68` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/audit_test.go:83` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/audit_test.go:108` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/aws_honey_trail_queue_test.go:14` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/aws_honey_trail_queue_test.go:21` | test-only file reference path (CWE-798) |
| `internal/config/config.go:4433` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/config/config.go:4716` | names a file path, not a credential value (CWE-798) |
| `internal/config/config.go:5421` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/config/config_awskms_test.go:25` | credential file paths only, no credential value (CWE-798) |
| `internal/config/config_gcpkms_azurekv_test.go:25` | credential file paths only, no credential value (CWE-798) |
| `internal/config/config_gcpkms_azurekv_test.go:28` | credential file paths only, no credential value (CWE-798) |
| `internal/config/config_key_dates_test.go:18` | credential file paths only (CWE-798) |
| `internal/config/config_key_dates_test.go:32` | a token file path, no value (CWE-798) |
| `internal/config/config_test.go:64` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:187` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:430` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:436` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:439` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:442` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/config_test.go:445` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/deny_credential_test.go:17` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/deny_credential_test.go:19` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/deny_credential_test.go:49` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/external_ca_test.go:60` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:67` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:99` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:101` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:102` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:103` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:104` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:105` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:106` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:107` | a deliberately malformed reference the validator must refuse; no credential (CWE-798) |
| `internal/config/external_ca_test.go:108` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:111` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:113` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:114` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:115` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:116` | a deliberately malformed reference the validator must refuse; no credential (CWE-798) |
| `internal/config/external_ca_test.go:117` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:121` | fabricated fixture reference, no credential (CWE-798) |
| `internal/config/external_ca_test.go:138` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/external_ca_test.go:162` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/kerberos_test.go:8` | fabricated fixture paths and identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/config/ldap_test.go:8` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/managed_keys_azure_workload_test.go:15` | fixture tenant/client UUIDs and a token path, no credential value (CWE-798) |
| `internal/config/managed_keys_azure_workload_test.go:43` | fixture tenant/client UUIDs and a token path, no credential value (CWE-798) |
| `internal/config/managed_keys_gcp_workload_test.go:18` | a token path, no credential value (CWE-798) |
| `internal/config/managed_keys_gcp_workload_test.go:47` | a pool audience, a service account and a token path, no credential value (CWE-798) |
| `internal/config/managed_keys_providers_test.go:81` | fabricated fixture values; nothing here is real (CWE-798) |
| `internal/config/migrate_config_test.go:24` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/migrate_config_test.go:47` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/misspelled_env_test.go:19` | names of settings with made-up values, no credential (CWE-798) |
| `internal/config/misspelled_env_test.go:29` | names of settings, no credential (CWE-798) |
| `internal/config/ntlm_test.go:8` | fabricated fixture paths and identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/config/oidc_test.go:13` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/oidc_test.go:123` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/oidc_test.go:182` | setting names and example addresses; no credential value present (CWE-798) |
| `internal/config/outbound_env_credential_bindings_test.go:32` | reference names only; no credential value (CWE-798) |
| `internal/config/postgres_transport_test.go:47` | fixture DSN, not a credential (CWE-798) |
| `internal/config/provider_identity_aud58_test.go:43` | values are configuration names and file paths, never secret bytes (CWE-798). |
| `internal/config/ratelimit_test.go:30` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/ratelimit_test.go:58` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/saml_test.go:8` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/scim_group_roles_test.go:14` | fixture file path, not a credential value (CWE-798) |
| `internal/config/scim_test.go:10` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/scim_test.go:57` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/scim_writeback_egress_test.go:14` | fabricated fixture path, no credential (CWE-798) |
| `internal/config/scim_writeback_egress_test.go:47` | fabricated fixture path, no credential (CWE-798) |
| `internal/config/scim_writeback_test.go:13` | fixture file paths, not credential values (CWE-798) |
| `internal/config/scim_writeback_test.go:19` | fixture file paths, not credential values (CWE-798) |
| `internal/config/scim_writeback_test.go:20` | fixture file paths, not credential values (CWE-798) |
| `internal/config/scim_writeback_test.go:28` | fixture file paths, not credential values (CWE-798) |
| `internal/config/scim_writeback_test.go:44` | fixture file paths, not credential values (CWE-798) |
| `internal/config/scim_writeback_test.go:47` | fixture file path, not a credential value (CWE-798) |
| `internal/config/secret_integrations_test.go:53` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/secret_integrations_test.go:1374` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secret_integrations_test.go:1378` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secret_integrations_test.go:1382` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secret_integrations_test.go:1386` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secret_integrations_test.go:1463` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/secret_integrations_test.go:1478` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/secret_integrations_test.go:1500` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/secret_integrations_test.go:1506` | test-only file reference paths, no credential values (CWE-798) |
| `internal/config/secrets_config_test.go:25` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secrets_config_test.go:47` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/secrets_config_test.go:89` | fabricated fixture path/identifiers; no credential value is present (CWE-798) |
| `internal/config/secrets_config_test.go:115` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/servicenow_cmdb_binding_test.go:12` | reference name only; no credential value (CWE-798) |
| `internal/config/servicenow_cmdb_binding_test.go:39` | reference name only; no credential value (CWE-798) |
| `internal/config/servicenow_cmdb_binding_test.go:40` | variable name only; no credential value (CWE-798) |
| `internal/config/servicenow_cmdb_binding_test.go:41` | reference name only; no credential value (CWE-798) |
| `internal/config/servicenow_cmdb_binding_test.go:58` | a reference to an environment variable name, not a credential value (CWE-798) |
| `internal/config/setup.go:124` | a file path, not a credential (CWE-798) |
| `internal/config/setup.go:128` | a file name, not a credential (CWE-798) |
| `internal/config/signer_config_test.go:53` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/signer_config_test.go:67` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/signer_config_test.go:75` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/signer_config_test.go:91` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/signer_config_test.go:164` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/config/signer_config_test.go:174` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/acm/acm_test.go:20` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/actionenv_file_test.go:18` | a made-up value that has to be taken out (CWE-798) |
| `internal/connector/azurekv/token_test.go:20` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/azurekv/token_test.go:63` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/cisco/cisco_test.go:22` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/cisco/ciscotest/ciscotest_test.go:16` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/gcpcm/gcpcm_test.go:18` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/kemp/kemp_test.go:65` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/connector/paloalto/paloalto_test.go:30` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/crypto/crewjamsaml/schema.go:657` | fixed public SAML status URI, not a credential (CWE-798) |
| `internal/crypto/crewjamsaml/schema.go:675` | fixed public SAML status URI, not a credential (CWE-798) |
| `internal/crypto/jks/jceks_test.go:22` | a fixture file path, not a credential (CWE-798) |
| `internal/crypto/pfx/keyentries_test.go:20` | keytool's published default store password on a test fixture; not a credential (CWE-798) |
| `internal/crypto/ssh_account_password.go:43` | a command path the profile runs, not a credential (CWE-798) |
| `internal/crypto/ssh_account_password.go:44` | a command path the profile runs, not a credential (CWE-798) |
| `internal/crypto/trust/trust_test.go:53` | public certificate fingerprints verify shipped root exclusions (CWE-798) |
| `internal/custody/custody.go:102` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/decommission/reprotect/credential_test.go:16` | NewCredentialID is public fixture metadata, not credential material (CWE-798). |
| `internal/discovery/adcs/endpoint_probe_test.go:15` | public logical reference fixture, never a credential value (CWE-798). |
| `internal/discovery/adcs/source_test.go:106` | public secret:// reference fixture; contains no credential value (CWE-798). |
| `internal/discovery/apikey/apikey_test.go:13` | synthetic credential REFERENCE (ref + fingerprint only, no value): the package's contract (CWE-798) |
| `internal/discovery/apikey/apikey_test.go:20` | synthetic credential REFERENCE (ref + fingerprint only, no value): the package's contract (CWE-798) |
| `internal/discovery/apikey/apikey_test.go:25` | synthetic credential REFERENCE (ref + fingerprint only, no value): the package's contract (CWE-798) |
| `internal/discovery/cloudkeys/awsiamkeys/awsiamkeys_test.go:80` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/discovery/cloudkeys/awsiamkeys/deactivate_test.go:34` | fabricated fixture signing value; no value is real (CWE-798) |
| `internal/discovery/cloudsecret/apikeys.go:28` | a hash domain-separation tag, not a credential (CWE-798) |
| `internal/discovery/cloudsecret/outcomes_test.go:35` | fabricated fixture secret name; the test needs the shape, no value is real (CWE-798) |
| `internal/discovery/cloudsecret/secretstoretest/conjur.go:33` | a stand-in's fixed fake access token, not a credential (CWE-798) |
| `internal/discovery/lbtls/awselb/awselb_test.go:41` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/discovery/lbtls/awselb/awselb_test.go:75` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/discovery/lbtls/bigip/bigip_test.go:40` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/discovery/lbtls/bigip/bigip_test.go:69` | a URL carrying credentials, built to prove it is refused; no value is real (CWE-798) |
| `internal/discovery/netpath/awsnetpath/awsnetpath_test.go:18` | fabricated fixture credential (CWE-798) |
| `internal/discovery/netpath/azurenetpath/azurenetpath_test.go:18` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/discovery/netpath/gcpnetpath/gcpnetpath_test.go:15` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/dns/akamai/akamai_test.go:26` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/dns/cloudflare/cloudflare_test.go:24` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/dns/egress/write_only_credential_test.go:40` | fabricated (CWE-798) |
| `internal/dns/googledns/googledns_test.go:314` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/dns/ns1/ns1.go:50` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/dns/ns1/ns1_test.go:22` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/dns/ultradns/ultradns_test.go:22` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/dynsecret/access_test.go:211` | test fixture DSNs with a dummy password; the test asserts it never reaches the target ref (CWE-798) |
| `internal/dynsecret/clickhouse_test.go:28` | fabricated lab administrator password (CWE-798) |
| `internal/dynsecret/couchbase_test.go:32` | fabricated stand-in administrator (CWE-798) |
| `internal/dynsecret/elasticsearch_test.go:29` | fabricated lab administrator password (CWE-798) |
| `internal/dynsecret/ibm_api_connect_test.go:42` | fabricated stand-in platform credentials (CWE-798) |
| `internal/dynsecret/ibm_api_connect_test.go:46` | fabricated stand-in token (CWE-798) |
| `internal/dynsecret/milvus_test.go:38` | fabricated stand-in administrator (CWE-798) |
| `internal/dynsecret/mongodb_atlas_test.go:34` | fabricated stand-in service account (CWE-798) |
| `internal/dynsecret/native_expiry.go:36` | a credential kind's name, no credential value (CWE-798) |
| `internal/dynsecret/native_expiry.go:37` | a credential kind's name, no credential value (CWE-798) |
| `internal/dynsecret/oauth_client_auth_refresh_test.go:135` | fabricated lab client secret, form-encoded (CWE-798) |
| `internal/dynsecret/oauth_client_auth_refresh_test.go:379` | fabricated fixture secret (CWE-798) |
| `internal/dynsecret/oauth_client_credentials.go:81` | a registered URN naming the assertion type, not a credential (CWE-798) |
| `internal/dynsecret/oauth_client_credentials_test.go:29` | fabricated lab client secret, form-encoded (CWE-798) |
| `internal/dynsecret/oauth_client_credentials_test.go:190` | fabricated fixture secret; the case fails on its scope (CWE-798) |
| `internal/dynsecret/postgres_decoy_test.go:17` | placeholder test DSNs, not credentials (CWE-798) |
| `internal/dynsecret/postgres_decoy_test.go:21` | placeholder test DSNs, not credentials (CWE-798) |
| `internal/dynsecret/rabbitmq_test.go:35` | fabricated lab administrator password (CWE-798) |
| `internal/dynsecret/tailscale_test.go:30` | fabricated stand-in API token (CWE-798) |
| `internal/dynsecret/totp_test.go:13` | the RFC 6238 test-vector seed, not a credential (CWE-798) |
| `internal/events/external_nats_security_test.go:21` | fabricated credential tests URL-secret rejection (CWE-798) |
| `internal/eventspec/eventspec.go:85` | an actor name, not a credential (CWE-798) |
| `internal/mcpserver/mcpserver_test.go:82` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/mdm/entra_test.go:21` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/mdm/entra_test.go:22` | an unsigned stand-in token shape, not a credential (CWE-798) |
| `internal/mdm/entra_test.go:99` | malformed stand-in token responses, no credential value (CWE-798) |
| `internal/mdm/jamf_client.go:30` | an endpoint path, not a credential (CWE-798) |
| `internal/mdm/jamf_client_test.go:20` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/mdm/jamf_client_test.go:21` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/mdm/jamf_client_test.go:110` | a stand-in response with no token in it (CWE-798) |
| `internal/notify/endpoint_seal_test.go:8` | fabricated URL fixtures, none is a real credential (CWE-798) |
| `internal/notify/notify.go:80` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/notify/notify.go:121` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/notify/notify.go:235` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/notify/notify.go:238` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/notify/webhook/webhook_test.go:23` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/oauthrevoke/oauthrevoke_test.go:14` | fabricated fixture credential (CWE-798) |
| `internal/operator/client.go:39` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/generated_keys_test.go:29` | fabricated fixture identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/generated_keys_test.go:89` | fabricated fixture identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/generated_keys_test.go:117` | fabricated fixture identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/generated_keys_test.go:120` | the value is the name of a Kubernetes Secret object, not a credential (CWE-798) |
| `internal/operator/generated_keys_test.go:226` | fabricated fixture identifiers; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/generated_keys_test.go:229` | the value is the name of a Kubernetes Secret object, not a credential (CWE-798) |
| `internal/operator/networking_test.go:61` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/networking_test.go:192` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/reconcile_test.go:518` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/reconcile_test.go:532` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/operator/secretinjection.go:24` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:25` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:26` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:27` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:29` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:30` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:31` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:32` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretinjection.go:33` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretsync.go:28` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretsync.go:29` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretsync.go:30` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/operator/secretsync.go:31` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/orchestrator/cmdb_sweep_test.go:17` | TokenRef is a non-secret locator in a deterministic fixture (CWE-798). |
| `internal/orchestrator/outbox_internal_test.go:1329` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/orchestrator/outbox_internal_test.go:1378` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/outboundcred/outboundcred_test.go:24` | a reference name, no credential value (CWE-798) |
| `internal/outboundcred/outboundcred_test.go:88` | a reference name, no credential value (CWE-798) |
| `internal/perf/capacity.go:11` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/perf/perf_test.go:315` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/perf/scale.go:63` | a fabricated credential only the in-process ACM double accepts (CWE-798) |
| `internal/projections/apitoken_test.go:59` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/projections/cli_api_test.go:90` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/projections/credential_usage.go:21` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/credential_usage.go:23` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/discovery_secret_move.go:20` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/discovery_secret_move.go:23` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/discovery_secret_move.go:26` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/local_signin.go:26` | an event type name, not a credential (CWE-798) |
| `internal/projections/local_signin.go:28` | an event type name, not a credential (CWE-798) |
| `internal/projections/projections.go:401` | an event type name, not a credential (CWE-798) |
| `internal/projections/secret_copy_removal.go:9` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_deliveries.go:16` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_integrations.go:257` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_integrations.go:259` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_migration.go:21` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:22` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:23` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:24` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:25` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:26` | event type name, no credential (CWE-798) |
| `internal/projections/secret_migration.go:27` | event type name, no credential (CWE-798) |
| `internal/projections/secret_projects.go:17` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_projects.go:18` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_projects.go:19` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_projects.go:20` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_projects.go:23` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_projects.go:24` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_read.go:20` | event type name; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:18` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:19` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:20` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:21` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:22` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:23` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:24` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/projections/secret_scoped_sync.go:26` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/protocols/acme/eab.go:344` | an event type name, not credential material (CWE-798) |
| `internal/protocols/acme/eab_rotation_test.go:34` | fabricated fixture reference, not secret material (CWE-798) |
| `internal/protocols/acme/eab_rotation_test.go:248` | fabricated fixture reference, not secret material (CWE-798) |
| `internal/protocols/acme/email_reply_test.go:23` | RFC 8823 test token and digest, not a credential (CWE-798) |
| `internal/reconcile/awskmssource_test.go:20` | fabricated fixture credential (CWE-798) |
| `internal/reconcile/cloudkms_gcp_azure_test.go:19` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/reconcile/conformance/cloud_kms_dates_e2e_test.go:33` | fabricated fixture credential (CWE-798) |
| `internal/reconcile/conformance/cloud_kms_e2e_test.go:34` | fabricated fixture credential (CWE-798) |
| `internal/reconcile/conformance/cloud_kms_e2e_test.go:154` | fabricated fixture credential (CWE-798) |
| `internal/reconcile/conformance/cloud_kms_gcp_azure_e2e_test.go:33` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/reconcile/conformance/cloud_kms_operation_note_e2e_test.go:33` | fabricated fixture credential (CWE-798) |
| `internal/rehearsal/rehearsal.go:27` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/revocationhealth/contract_test.go:91` | a non-secret secret:// reference fixture, not secret material (CWE-798). |
| `internal/risk/contextual_test.go:198` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/risk/contextual_test.go:220` | fabricated identifier, not credential material (CWE-798) |
| `internal/scanannotate/scanannotate_test.go:14` | fabricated fixture credential (CWE-798) |
| `internal/schedulerhistory/history_test.go:12` | deliberately toxic non-routable fixture proves redaction (CWE-798). |
| `internal/schedulerhistory/history_test.go:81` | deliberately toxic fixture proves closed parsing without echo (CWE-798). |
| `internal/secretscan/collected_annotation_test.go:16` | an env: reference name, no credential value (CWE-798) |
| `internal/secretscan/collected_annotation_test.go:21` | an env: reference name, no credential value (CWE-798) |
| `internal/secretscan/known_value_test.go:17` | fabricated decoy fixture; no value is real (CWE-798) |
| `internal/secretscan/repository_annotation_test.go:14` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/secretscan/repository_credential_test.go:109` | fabricated fixture token for the stand-in host (CWE-798) |
| `internal/secretscan/trstctl_rules_test.go:19` | format and rule names, not credentials (CWE-798) |
| `internal/secretscan/validity/providers_test.go:207` | a key file for a key generated at run time for the stand-in, not a credential (CWE-798) |
| `internal/secretsync/failure_cause.go:14` | the name of a cause, not a credential (CWE-798) |
| `internal/secretsync/parameter_store_scoped_test.go:20` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/acme_adcs_upstream_served_test.go:188` | fabricated test-only webhook credential (CWE-798) |
| `internal/server/acme_dns01_authorization_served_test.go:71` | logical fixture reference (CWE-798) |
| `internal/server/acme_dns01_live_txt_served_test.go:28` | fabricated fixture reference, no value is real (CWE-798) |
| `internal/server/acme_dns01_propagation_stock_test.go:302` | secret reference, no credential value (CWE-798) |
| `internal/server/acme_dns01_propagation_stock_test.go:658` | secret reference, no credential value (CWE-798) |
| `internal/server/acme_dns01_qualification.go:25` | this is an operator-facing disclosure sentence, not credential material. |
| `internal/server/acme_dns01_suspension_served_test.go:65` | secret reference, no credential value (CWE-798) |
| `internal/server/acme_dns01_waiting_served_test.go:177` | secret reference, no credential value (CWE-798) |
| `internal/server/acme_dns_persist_delegated_served_test.go:49` | a secret:// reference, no credential value (CWE-798) |
| `internal/server/acme_dns_persist_policy_served_test.go:42` | fabricated fixture reference, no value is real (CWE-798) |
| `internal/server/acme_eab_rotation_served_test.go:40` | logical fixture name, not secret material (CWE-798) |
| `internal/server/acme_eab_rotation_served_test.go:41` | a reference, not secret material (CWE-798) |
| `internal/server/adcs_endpoint_probe_command_test.go:23` | public secret:// reference fixture; contains no credential value (CWE-798). |
| `internal/server/adcs_endpoint_probe_command_test.go:78` | a public reference fixture, no credential value (CWE-798). |
| `internal/server/adcs_endpoint_probe_command_test.go:122` | public secret:// reference fixture; contains no credential value (CWE-798). |
| `internal/server/adcs_endpoint_probe_served_test.go:28` | public logical reference fixture, no credential value (CWE-798). |
| `internal/server/adcs_inventory_served_test.go:42` | this is a logical fixture name, not secret material (CWE-798). |
| `internal/server/adcs_inventory_served_test.go:43` | this is a non-secret reference, not secret material (CWE-798). |
| `internal/server/adcs_nested_command_test.go:23` | public secret:// reference fixture; contains no credential value (CWE-798). |
| `internal/server/adcs_nested_command_test.go:78` | a public reference fixture, no credential value (CWE-798). |
| `internal/server/adcs_nested_command_test.go:122` | public secret:// reference fixture; contains no credential value (CWE-798). |
| `internal/server/adcs_nested_samba_test.go:65` | public logical fixture reference (CWE-798). |
| `internal/server/adcs_nested_samba_test.go:66` | public reference, never a credential value (CWE-798). |
| `internal/server/agent_jobs_served_test.go:23` | secret-store reference/pointer, never credential material (CWE-798) |
| `internal/server/aisurface_served_test.go:114` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/application_secret_settled_served_test.go:46` | the name of a secret, not its value (CWE-798) |
| `internal/server/application_view_served_test.go:30` | fabricated test-only credential (CWE-798) |
| `internal/server/approval_once_served_test.go:279` | a made-up value of this test (CWE-798) |
| `internal/server/approval_once_served_test.go:387` | a made-up value of this test (CWE-798) |
| `internal/server/approval_once_served_test.go:398` | a made-up value of this test (CWE-798) |
| `internal/server/assistant_approver_reads_what_runs_test.go:179` | a made-up webhook key of this test (CWE-798) |
| `internal/server/attack_path_azure_served_test.go:27` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/attack_path_azure_served_test.go:72` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/attack_path_gcp_served_test.go:26` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/attack_path_gcp_served_test.go:57` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/attack_path_ipv6_served_test.go:27` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/attack_path_ipv6_served_test.go:81` | credential references only (CWE-798) |
| `internal/server/attack_path_lb_served_test.go:31` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/attack_path_lb_served_test.go:92` | credential references only (CWE-798) |
| `internal/server/attack_path_scheduled_served_test.go:24` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/attack_path_scheduled_served_test.go:55` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/attack_path_served_test.go:45` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/attack_path_served_test.go:103` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/attack_path_severity_served_test.go:25` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/attack_path_severity_served_test.go:90` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_about_served_test.go:45` | fabricated test-only credential (CWE-798) |
| `internal/server/audit_feed_elastic_auth_served_test.go:49` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_elastic_auth_served_test.go:82` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_index_template_lab_test.go:68` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_lab_p5_test.go:69` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_lab_p5_test.go:70` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_lab_p5_test.go:71` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_name_conflict_served_test.go:29` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_name_conflict_served_test.go:71` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_protected_served_test.go:88` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_refusal_test.go:60` | fabricated test header values, no real credential (CWE-798) |
| `internal/server/audit_feed_relp_lab_test.go:41` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_relp_served_test.go:49` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_restart_cr1015_test.go:40` | locator, not a secret |
| `internal/server/audit_feed_rsyslog_content_lab_test.go:40` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_served_test.go:47` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_served_test.go:148` | the credential-bearing URL is a negative fixture that production must reject (CWE-798). |
| `internal/server/audit_feed_served_test.go:166` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_served_test.go:173` | token_ref is a non-secret environment locator (CWE-798). |
| `internal/server/audit_feed_syslog_elastic_served_test.go:63` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_syslog_elastic_served_test.go:65` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_syslog_elastic_served_test.go:67` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:48` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/audit_feed_syslog_mtls_served_test.go:56` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/auth_unit_test.go:103` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/aws_acm_listener_rollback_served_test.go:51` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/aws_honeytoken_served_test.go:145` | the fixture's fake decoy secret, not a credential (CWE-798) |
| `internal/server/aws_honeytoken_trail_queue_served_test.go:127` | the test's own stand-in session values, not credentials (CWE-798) |
| `internal/server/azure_keyvault_rollback_served_test.go:84` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/azure_workload_identity_served_test.go:26` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/c0164_n0283_ticket_binding_served_test.go:26` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:50` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:81` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:91` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:95` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:158` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:180` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0376_relay_redeem_served_test.go:184` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/c0480_ticket_approver_served_test.go:39` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/cloud_access_keys_azure_served_test.go:75` | a credential reference only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_access_keys_gcp_served_test.go:83` | a credential reference only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_access_keys_served_test.go:82` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_access_keys_served_test.go:267` | the test's own stand-in signing value, not a credential (CWE-798) |
| `internal/server/cloud_access_keys_served_test.go:275` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_access_keys_served_test.go:374` | the test's own stand-in signing value, not a credential (CWE-798) |
| `internal/server/cloud_access_keys_served_test.go:382` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_certificate_revocation_served_test.go:55` | fabricated fixture credential references; no value is real (CWE-798) |
| `internal/server/cloud_change_declaration_cr008_served_test.go:48` | fabricated fixture values; no value is real (CWE-798) |
| `internal/server/cloud_key_replace_served_test.go:38` | the test's own stand-in signing value, not a credential (CWE-798) |
| `internal/server/cloud_key_replace_served_test.go:64` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_kms_keys_served_test.go:57` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/cloud_relay_execution_served_test.go:39` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/cloud_relay_execution_served_test.go:40` | a secret-store NAME the target references, not a credential value (CWE-798) |
| `internal/server/cloud_removal_waiting_served_test.go:34` | a made-up refusal of this test (CWE-798) |
| `internal/server/cloud_removal_waiting_served_test.go:107` | a made-up value of this test (CWE-798) |
| `internal/server/cmdb_served_test.go:32` | credential reference (env: pointer), no credential value present (CWE-798) |
| `internal/server/cmdb_served_test.go:36` | credential reference (secret store pointer), no credential value present (CWE-798) |
| `internal/server/cmdb_served_test.go:44` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/connector_rollback_control_plane_served_test.go:29` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/cr048_repository_credential_served_test.go:32` | test canary (CWE-798) |
| `internal/server/cr048_repository_credential_served_test.go:33` | test canary (CWE-798) |
| `internal/server/cr048_repository_credential_served_test.go:150` | the fabricated file reference is a test selector, not secret material (CWE-798) |
| `internal/server/cr277_secret_sync_served_test.go:20` | fabricated fixture credential, never a real service token (CWE-798) |
| `internal/server/cr394_399_reference_shape_served_test.go:22` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr394_399_reference_shape_served_test.go:32` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr394_399_reference_shape_served_test.go:39` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr394_399_reference_shape_served_test.go:46` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr394_399_reference_shape_served_test.go:62` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr408_scan_reference_shape_served_test.go:23` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr408_scan_reference_shape_served_test.go:25` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr408_scan_reference_shape_served_test.go:27` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr409_oauth_source_kind_served_test.go:26` | fabricated secret reference fixture, no credential value (CWE-798) |
| `internal/server/cr409_oauth_source_kind_served_test.go:97` | fabricated invalid reference fixture, no credential value (CWE-798) |
| `internal/server/cr597_redis_native_test.go:29` | fabricated test administrator credential (CWE-798) |
| `internal/server/credential_file_line_break_test.go:35` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/decoy_secret_scan_served_test.go:28` | fabricated decoy fixture; no value is real (CWE-798) |
| `internal/server/decoy_secret_scan_served_test.go:29` | fabricated fixture; no value is real (CWE-798) |
| `internal/server/decoy_secret_scan_served_test.go:57` | a decoy's path and label, no credential value (CWE-798) |
| `internal/server/destination_first_verification_served_test.go:38` | fabricated test-only credential (CWE-798) |
| `internal/server/discovery_cloud_outcomes_served_test.go:51` | env credential references and fixture endpoints; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_cloud_outcomes_served_test.go:52` | env credential reference, not a value (CWE-798) |
| `internal/server/discovery_cloud_outcomes_served_test.go:53` | env credential reference, not a value (CWE-798) |
| `internal/server/discovery_cloud_unbuilt_provider_served_test.go:44` | env credential references and fixture endpoints; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_cloud_unbuilt_provider_served_test.go:45` | env credential reference, not a value (CWE-798) |
| `internal/server/discovery_cloud_unbuilt_provider_served_test.go:46` | env credential reference, not a value (CWE-798) |
| `internal/server/discovery_recovery_served_test.go:205` | reference names only; fixture values are synthetic and never shipped |
| `internal/server/discovery_recovery_served_test.go:214` | reference names only; fixture values are synthetic and never shipped |
| `internal/server/discovery_recovery_served_test.go:223` | reference names only; fixture values are synthetic and never shipped |
| `internal/server/discovery_recovery_served_test.go:231` | metadata-only fabricated token reference; no credential value is present |
| `internal/server/discovery_reobserved_alert_served_test.go:50` | MCP finding metadata naming a field, no credential (CWE-798) |
| `internal/server/discovery_served_test.go:652` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:654` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:773` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1051` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1152` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1158` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1197` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1210` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1236` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1430` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:1442` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2164` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2297` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2306` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2471` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2610` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2632` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2807` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2819` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_served_test.go:2830` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/discovery_source_delete_served_test.go:82` | names of variables, no credential (CWE-798) |
| `internal/server/dynamic_secret_access_cloud_served_test.go:39` | fabricated fixture credential; the stand-in needs the shape, no value is real (CWE-798) |
| `internal/server/dynamic_secret_api_connect_served_test.go:42` | fabricated stand-in token (CWE-798) |
| `internal/server/dynamic_secret_atlas_served_test.go:44` | fabricated stand-in service account (CWE-798) |
| `internal/server/dynamic_secret_clickhouse_served_test.go:44` | fabricated lab administrator password (CWE-798) |
| `internal/server/dynamic_secret_couchbase_served_test.go:41` | fabricated stand-in administrator (CWE-798) |
| `internal/server/dynamic_secret_elasticsearch_served_test.go:58` | fabricated lab administrator password (CWE-798) |
| `internal/server/dynamic_secret_milvus_served_test.go:44` | fabricated stand-in administrator (CWE-798) |
| `internal/server/dynamic_secret_oauth_served_test.go:60` | fabricated lab client secret (CWE-798) |
| `internal/server/dynamic_secret_rabbitmq_served_test.go:33` | fabricated lab administrator password (CWE-798) |
| `internal/server/dynamic_secret_tailscale_served_test.go:48` | fabricated stand-in API token (CWE-798) |
| `internal/server/dynamic_secret_totp_lab_test.go:38` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/endpoint_replacement_served_test.go:29` | fabricated test-only credential (CWE-798) |
| `internal/server/envoy_endpoint_admission_served_test.go:104` | canonical reference in a denied-request fixture; no credential value (CWE-798) |
| `internal/server/envref_best_effort_cr008_served_test.go:26` | reference names only (CWE-798) |
| `internal/server/envref_best_effort_cr008_served_test.go:27` | reference names only (CWE-798) |
| `internal/server/envref_best_effort_cr008_served_test.go:28` | reference names only (CWE-798) |
| `internal/server/envref_best_effort_cr008_served_test.go:29` | fabricated fixture value (CWE-798) |
| `internal/server/envref_best_effort_cr008_served_test.go:30` | fabricated fixture value (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:32` | fabricated fixture value (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:33` | fabricated fixture value (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:34` | fabricated fixture value (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:35` | fabricated fixture value (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:36` | reference names only (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:37` | reference names only (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:38` | reference names only (CWE-798) |
| `internal/server/envref_second_destination_cr008_served_test.go:39` | reference names only (CWE-798) |
| `internal/server/envref_stored_cloud_change_cr008_served_test.go:33` | a reference name only (CWE-798) |
| `internal/server/envref_stored_cloud_change_cr008_served_test.go:34` | fabricated fixture values (CWE-798) |
| `internal/server/envref_stored_cloud_change_cr008_served_test.go:35` | fabricated fixture values; no value is real (CWE-798) |
| `internal/server/envref_stored_cloud_change_cr008_served_test.go:113` | fabricated fixture values; no value is real (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:36` | reference names only (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:37` | reference names only (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:38` | reference names only (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:39` | reference names only (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:40` | reference names only (CWE-798) |
| `internal/server/envref_stored_feeds_cr008_served_test.go:44` | fabricated fixture values; no value is real (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:83` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:84` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:85` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:86` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:87` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:88` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:89` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:90` | reference names only (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:97` | fabricated fixture value; no value is real (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:100` | fabricated fixture values; the test needs the shape, no value is real (CWE-798) |
| `internal/server/envref_stored_sources_cr008_served_test.go:123` | fabricated fixture values; no value is real (CWE-798) |
| `internal/server/esxi_vcsim_served_test.go:268` | fabricated test-only password for the simulator (CWE-798) |
| `internal/server/esxi_vcsim_served_test.go:356` | fabricated test-only password for the simulator (CWE-798) |
| `internal/server/external_ca_worker_death_served_test.go:138` | secret reference, no credential value (CWE-798) |
| `internal/server/external_observer_served_test.go:62` | fabricated fixture credential (CWE-798) |
| `internal/server/first_run_binaries_test.go:198` | a throwaway test passphrase for a lab install (CWE-798) |
| `internal/server/full_restore_references_test.go:22` | row IDs of the test, no credential (CWE-798) |
| `internal/server/gcp_workload_identity_served_test.go:27` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/issuance_dispatcher_test.go:845` | fabricated fixture credential (CWE-798) |
| `internal/server/issuance_dispatcher_test.go:849` | test case names and expected error text; no credential value present (CWE-798) |
| `internal/server/itsm_served_test.go:27` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:36` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:128` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:137` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:150` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:186` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:195` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:214` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_served_test.go:222` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_ticket_close_served_test.go:27` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_ticket_close_served_test.go:36` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/itsm_tickets_served_test.go:299` | an env: reference to a test-only value (CWE-798) |
| `internal/server/itsm_tickets_served_test.go:303` | an env: reference to a test-only value (CWE-798) |
| `internal/server/itsm_tickets_served_test.go:390` | an env: reference to a test-only value (CWE-798) |
| `internal/server/itsm_tickets_served_test.go:474` | an env: reference to a test-only value (CWE-798) |
| `internal/server/itsm_tickets_served_test.go:565` | the name of a test-only secret (CWE-798) |
| `internal/server/jira_csv_annotation_served_test.go:23` | fabricated fixture credential (CWE-798) |
| `internal/server/jira_csv_annotation_served_test.go:38` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/server/journey_delivery_served_test.go:36` | fabricated test-only credential (CWE-798) |
| `internal/server/journey_delivery_served_test.go:565` | fabricated test-only credential (CWE-798) |
| `internal/server/journey_delivery_served_test.go:740` | fabricated test-only credential (CWE-798) |
| `internal/server/journey_delivery_served_test.go:965` | fabricated test-only credential (CWE-798) |
| `internal/server/key_vault_disable_served_test.go:81` | test-only environment variable names, no credential values (CWE-798) |
| `internal/server/leaked_credential_correlation_served_test.go:107` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/server/listener_sessions_report_served_test.go:29` | fabricated test-only credential (CWE-798) |
| `internal/server/load_balancer_tls_served_test.go:31` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/load_balancer_tls_served_test.go:32` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/load_balancer_tls_served_test.go:74` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/load_balancer_tls_served_test.go:75` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/load_balancer_tls_served_test.go:77` | credential references only; no credential value enters the config (CWE-798) |
| `internal/server/m0055_private_copy_served_test.go:43` | fabricated fixture (CWE-798) |
| `internal/server/m0055_third_party_swap_served_test.go:41` | fabricated fixture (CWE-798) |
| `internal/server/m0084_dns_persist_caa_served_test.go:24` | fabricated fixture reference, no value is real (CWE-798) |
| `internal/server/mcp_inventory_validity_served_test.go:218` | closed-shape test metadata naming fields and verdicts, no credential (CWE-798) |
| `internal/server/mcp_inventory_validity_served_test.go:219` | closed-shape test metadata naming fields and verdicts, no credential (CWE-798) |
| `internal/server/mcp_inventory_validity_served_test.go:220` | closed-shape test metadata naming fields and verdicts, no credential (CWE-798) |
| `internal/server/mcp_inventory_validity_served_test.go:221` | closed-shape test metadata naming fields and verdicts, no credential (CWE-798) |
| `internal/server/mdm_check_in_waves_served_test.go:77` | a secret:// reference name, not a credential (CWE-798) |
| `internal/server/mdm_check_ins_served_test.go:211` | logical fixture reference, no value is real (CWE-798) |
| `internal/server/mdm_jamf_api_client_served_test.go:30` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/mdm_jamf_mobile_served_test.go:27` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/mdm_jamf_mobile_served_test.go:70` | credential reference, no credential value present (CWE-798) |
| `internal/server/mdm_poller_served_test.go:34` | credential reference (env: pointer), no credential value present (CWE-798) |
| `internal/server/mdm_poller_served_test.go:37` | credential reference (secret store pointer), no credential value present (CWE-798) |
| `internal/server/mdm_scep_challenge_c0155_served_test.go:35` | a secret:// reference in a test fixture |
| `internal/server/mdm_scep_dynamic_served_test.go:122` | a secret:// reference in a test fixture, not a credential value (CWE-798) |
| `internal/server/mdm_scep_dynamic_served_test.go:248` | a secret:// reference in a test fixture, not a credential value (CWE-798) |
| `internal/server/migration_cloud_store_lb_served_test.go:61` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/migration_cloud_store_relay_midrun_served_test.go:35` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/migration_cloud_store_served_test.go:41` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/n0026_configurer_authority_served_test.go:27` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/native_connectors_served_test.go:46` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/native_connectors_served_test.go:48` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/native_connectors_served_test.go:130` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798). |
| `internal/server/native_connectors_served_test.go:537` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/native_connectors_served_test.go:539` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/native_connectors_served_test.go:541` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/nhi_posture_oauth_served_test.go:67` | fabricated fixture credential (CWE-798) |
| `internal/server/nhi_posture_served_test.go:57` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/nhi_posture_served_test.go:163` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/nhi_posture_served_test.go:196` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/nhi_posture_served_test.go:598` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/notification_tenant_channel_families_served_test.go:87` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/notification_tenant_channel_families_served_test.go:88` | fabricated fixture credential (CWE-798) |
| `internal/server/oauth_provider_action_served_test.go:34` | fabricated fixture credential (CWE-798) |
| `internal/server/oauth_readback_served_test.go:23` | fabricated fixture credential (CWE-798) |
| `internal/server/oauth_readback_served_test.go:40` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/oauth_tenant_consent_served_test.go:26` | fabricated fixture credential (CWE-798) |
| `internal/server/oauth_tenant_consent_served_test.go:45` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/oauth_unblock_served_test.go:24` | fabricated fixture credential (CWE-798) |
| `internal/server/oauth_unblock_served_test.go:36` | token_ref is a non-secret environment locator (CWE-798) |
| `internal/server/oidc_client_secret_ref_served_test.go:28` | the name a secret is stored under; no credential value present (CWE-798) |
| `internal/server/oidc_issuer.go:127` | the token endpoint's path and the token lifetime, no credential (CWE-798) |
| `internal/server/opaque_access_token.go:27` | a token prefix, not a credential (CWE-798) |
| `internal/server/operations_action_run_served_test.go:26` | fabricated test-only credential (CWE-798) |
| `internal/server/operations_ledger_served_test.go:47` | fabricated test-only credential (CWE-798) |
| `internal/server/operations_ledger_served_test.go:336` | fabricated test-only credential (CWE-798) |
| `internal/server/operations_ledger_served_test.go:455` | fabricated test-only credential (CWE-798) |
| `internal/server/outbound_credentials_test.go:26` | a reference name, no credential value (CWE-798) |
| `internal/server/outbound_env_credential_binding_served_test.go:76` | fabricated fixture values; the test needs the shape, no value is real (CWE-798) |
| `internal/server/pam_discovery_ad_served_test.go:35` | fabricated password of a throwaway test domain (CWE-798) |
| `internal/server/pam_gateway_aws_served_test.go:33` | a file path inside the test container, not a credential (CWE-798) |
| `internal/server/pam_gateway_mysql_served_test.go:102` | fabricated test-only password for a throwaway MySQL container (CWE-798) |
| `internal/server/protocols_certbot_aud73_test.go:18` | fabricated test-only webhook credential (CWE-798) |
| `internal/server/protocols_served_stock_clients_test.go:59` | fabricated test-only webhook credential (CWE-798) |
| `internal/server/protocols_served_stock_clients_test.go:198` | fabricated secret reference, never raw credential material (CWE-798) |
| `internal/server/protocols_served_test.go:488` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:552` | opaque fake secret reference used only by the local test provider (CWE-798). |
| `internal/server/protocols_served_test.go:793` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:898` | fabricated secret reference, never raw credential material (CWE-798) |
| `internal/server/protocols_served_test.go:1044` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:1081` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:1153` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:1235` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/protocols_served_test.go:1445` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/recovery_bad_rows_served_test.go:65` | SQL statements with made-up values, no credential (CWE-798) |
| `internal/server/redfish_mockup_served_test.go:191` | fabricated test-only password for the mockup (CWE-798) |
| `internal/server/registry_annotation_collect_served_test.go:61` | an env: reference to a test-only token, no credential value (CWE-798) |
| `internal/server/repository_code_scanning_served_test.go:31` | fabricated fixture credential (CWE-798) |
| `internal/server/repository_code_scanning_served_test.go:62` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/server/response_integrations_served_test.go:31` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/response_integrations_served_test.go:51` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/response_integrations_served_test.go:52` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/response_integrations_served_test.go:54` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/review_v2_c2_l2_verify_test.go:32` | test-only fixture value, not a credential (CWE-798) |
| `internal/server/review_v2_c2_l2_verify_test.go:70` | name of a test-only secret (CWE-798) |
| `internal/server/review_v2_c2_l2_verify_test.go:224` | test-only secret name (CWE-798) |
| `internal/server/revocation_ldap_served_test.go:37` | a logical fixture name, not secret material (CWE-798). |
| `internal/server/revocation_ldap_served_test.go:38` | a non-secret reference, not secret material (CWE-798). |
| `internal/server/rewrap_pending_sync_served_test.go:193` | this is a fixed non-secret idempotency marker in an isolated test |
| `internal/server/right_size_relay_served_test.go:34` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/right_size_relay_served_test.go:35` | a secret-store NAME the binding references, not a credential value (CWE-798) |
| `internal/server/run_connectors_test.go:327` | fabricated fixture credential (CWE-798) |
| `internal/server/scan_annotation_served_test.go:150` | fabricated fixture credential (CWE-798) |
| `internal/server/scheduler_history_assembled_test.go:35` | deliberately toxic non-routable fixture proves sanitation (CWE-798). |
| `internal/server/scheduler_history_sanitation_test.go:14` | deliberately toxic non-routable fixture proves sanitation (CWE-798). |
| `internal/server/secret_access_explain_served_test.go:100` | a secret:// reference in a test fixture, not a credential value (CWE-798) |
| `internal/server/secret_integrations.go:1862` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/server/secret_outside_change_served_test.go:109` | the name of a secret, not its value (CWE-798) |
| `internal/server/secret_outside_change_served_test.go:188` | a made-up value of this test (CWE-798) |
| `internal/server/secret_parameter_store_drift_served_test.go:29` | a stand-in fixture value, not a credential (CWE-798) |
| `internal/server/secret_reference_scope_served_test.go:150` | a secret:// reference or secret name in a test fixture, not a credential value (CWE-798) |
| `internal/server/secret_reference_scope_served_test.go:166` | a secret:// reference or secret name in a test fixture, not a credential value (CWE-798) |
| `internal/server/secret_reference_scope_served_test.go:184` | a secret:// reference or secret name in a test fixture, not a credential value (CWE-798) |
| `internal/server/secret_render_served_test.go:326` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:75` | fabricated fixture token for the stand-in host (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:132` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:133` | fabricated fixture reference, not a credential value (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:134` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:172` | tenant secret reference to fabricated fixture, not a credential value (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:192` | tenant secret reference, not the token (CWE-798) |
| `internal/server/secret_repository_private_clone_served_test.go:292` | tenant secret reference, not the token (CWE-798) |
| `internal/server/secret_scoped_sync_alert_served_test.go:81` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_scoped_sync_approval_served_test.go:33` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_scoped_sync_interval_served_test.go:25` | fabricated fixture credential; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_scoped_sync_replace_served_test.go:31` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_scoped_sync_served_test.go:196` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_scoped_sync_served_test.go:494` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_static_rotation_ldap_two_user_container_test.go:245` | fabricated lab password the first rotation retires (CWE-798) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:224` | fabricated lab password the first rotation retires (CWE-798) |
| `internal/server/secret_static_rotation_unix_container_test.go:34` | fabricated lab password the first rotation retires (CWE-798) |
| `internal/server/secret_store_api_key_served_test.go:107` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_api_key_served_test.go:109` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_api_key_served_test.go:110` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_api_key_served_test.go:111` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_generic_entropy_served_test.go:45` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/server/secret_store_more_scopes_served_test.go:91` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_more_scopes_served_test.go:93` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_more_scopes_served_test.go:160` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_more_scopes_served_test.go:161` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:148` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:149` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:150` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:151` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:279` | credential references to lab fixture values (CWE-798) |
| `internal/server/secret_store_od13_served_test.go:281` | credential references to lab fixture values (CWE-798) |
| `internal/server/secret_store_od14_served_test.go:51` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_od14_served_test.go:52` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_private_key_link_served_test.go:83` | a credential reference to a fabricated fixture value (CWE-798) |
| `internal/server/secret_store_providers_served_test.go:116` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_providers_served_test.go:118` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_providers_served_test.go:161` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_store_providers_served_test.go:162` | credential references to fabricated fixture values (CWE-798) |
| `internal/server/secret_sync_guess_served_test.go:19` | a made-up value of this test (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:352` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:409` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:468` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:526` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:579` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:651` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:690` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:783` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:843` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:928` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:973` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1046` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1132` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1186` | fabricated fixture credentials; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1245` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1312` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1398` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1471` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1551` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1649` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1696` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1756` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1819` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1898` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:1965` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2011` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2073` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2144` | fabricated fixture access key; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2359` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2444` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2496` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/secret_sync_hosted_targets_served_test.go:2548` | fabricated fixture credentials; no value is real (CWE-798) |
| `internal/server/secret_third_party_scan_retention_served_test.go:94` | fabricated fixture (CWE-798) |
| `internal/server/secret_third_party_scan_served_test.go:22` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secret_third_party_scan_signature_served_test.go:29` | fabricated fixture (CWE-798) |
| `internal/server/secret_validity_providers_served_test.go:124` | a key file for a key generated at run time for the stand-in, not a credential (CWE-798) |
| `internal/server/secret_validity_served_test.go:88` | an env: reference to a test-only value (CWE-798) |
| `internal/server/secrets_scan_served_test.go:260` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secrets_served_test.go:580` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secrets_served_test.go:2602` | fabricated STS exchange fixture; no real credential (CWE-798) |
| `internal/server/secrets_sync_served_test.go:589` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secrets_sync_served_test.go:601` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secrets_sync_served_test.go:612` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/secrets_sync_served_test.go:622` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/server_delivery_served_test.go:56` | fabricated fixture credential; no value is real (CWE-798) |
| `internal/server/service_account_ad_discovery_served_test.go:42` | configuration carries only a protected credential-file reference, never a credential value (CWE-798) |
| `internal/server/service_account_ad_reconcile_native_test.go:41` | protected owned lab credential-file reference, never credential bytes (CWE-798) |
| `internal/server/service_account_ad_reconcile_native_test.go:68` | protected owned lab credential-file reference, never credential bytes (CWE-798) |
| `internal/server/service_account_reconciliation_native_test.go:34` | protected owned lab credential-file reference only (CWE-798) |
| `internal/server/service_account_reconciliation_native_test.go:74` | separate protected owned lab reference only (CWE-798) |
| `internal/server/service_account_rotation_native_ad_test.go:37` | protected lab credential-file reference only, never a credential value (CWE-798) |
| `internal/server/servicenow_binding_rematch_test.go:28` | fabricated fixture reference; no value is real (CWE-798) |
| `internal/server/servicenow_binding_rematch_test.go:29` | fabricated fixture reference; no value is real (CWE-798) |
| `internal/server/servicenow_catalog_approvals_served_test.go:70` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/servicenow_two_way_served_test.go:143` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/servicenow_two_way_served_test.go:244` | an env: reference to a test-only value (CWE-798) |
| `internal/server/servicenow_two_way_served_test.go:261` | an env: reference to a test-only value (CWE-798) |
| `internal/server/servicenow_two_way_served_test.go:275` | an env: reference to a test-only value (CWE-798) |
| `internal/server/servicenow_work_notes_served_test.go:70` | the name of a test-only secret, not a credential (CWE-798) |
| `internal/server/slack_annotation_retry_served_test.go:25` | fabricated fixture credential (CWE-798) |
| `internal/server/slack_annotation_retry_served_test.go:85` | a credential reference to a fabricated fixture (CWE-798) |
| `internal/server/slack_app_lost_answer_served_test.go:31` | env: references to test-only values, no credential (CWE-798) |
| `internal/server/slack_app_served_test.go:145` | env: references to test-only values, no credential (CWE-798) |
| `internal/server/slack_socket_served_test.go:128` | env: references to test-only values, no credential (CWE-798) |
| `internal/server/slack_thread_collect_served_test.go:66` | an env: reference to a test-only stand-in token, no credential value (CWE-798) |
| `internal/server/ssh_agentless_collection_served_test.go:27` | public host pin, restricted account and vault-reference fixtures contain no credential value (CWE-798). |
| `internal/server/static_rotation_review_served_test.go:27` | fictitious account of a stand-in (CWE-798) |
| `internal/server/static_rotation_shown_access_served_test.go:23` | the password of a stand-in account that this test makes up (CWE-798) |
| `internal/server/target_refusal_served_test.go:77` | fabricated fixture value (CWE-798) |
| `internal/server/thirdparty_collect_served_test.go:241` | env: references to test-only stand-in tokens, no credential values (CWE-798) |
| `internal/server/thirdparty_collect_served_test.go:242` | env: references to test-only stand-in tokens, no credential values (CWE-798) |
| `internal/server/thirdparty_collect_served_test.go:243` | env: references to test-only stand-in tokens, no credential values (CWE-798) |
| `internal/server/thirdparty_collect_served_test.go:244` | env: references to test-only stand-in tokens, no credential values (CWE-798) |
| `internal/server/thirdparty_collect_served_test.go:245` | env: references to test-only stand-in tokens, no credential values (CWE-798) |
| `internal/server/thirdparty_collect_teams_confluence_served_test.go:103` | env: references to test-only stand-in values (CWE-798) |
| `internal/server/thirdparty_collect_teams_confluence_served_test.go:104` | env: references to test-only stand-in values (CWE-798) |
| `internal/server/thirdparty_collect_teams_confluence_served_test.go:105` | env: references to test-only stand-in values (CWE-798) |
| `internal/server/thirdparty_collect_teams_confluence_served_test.go:106` | env: references to test-only stand-in values (CWE-798) |
| `internal/server/ticket_intake_served_test.go:26` | credential reference (secret store pointer), no credential value present (CWE-798) |
| `internal/server/token_exchange.go:43` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/server/token_exchange.go:44` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/server/token_exchange.go:45` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/server/token_exchange.go:54` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/server/totp_seed_replace_served_test.go:33` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/totp_seed_replace_served_test.go:34` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/unvaulted_secret_posture_served_test.go:29` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/unvaulted_secret_posture_served_test.go:149` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/unvaulted_secret_posture_served_test.go:150` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/unvaulted_secret_posture_served_test.go:151` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/unvaulted_secret_posture_served_test.go:152` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/server/v2nd25_aws_iam_audience_replay_served_test.go:34` | fabricated local SigV4 test signing input, never a live AWS credential (CWE-798) |
| `internal/server/v2nd25_aws_iam_audience_replay_served_test.go:35` | fabricated local session-token fixture, never a live AWS credential (CWE-798) |
| `internal/server/v3_li4_l3_revocation_served_test.go:59` | fabricated lab client secret (CWE-798) |
| `internal/server/vendor_dcv_sectigo_served_test.go:103` | secret reference, no credential value (CWE-798) |
| `internal/server/vendor_dcv_served_test.go:98` | secret reference, no credential value (CWE-798) |
| `internal/server/vendor_dcv_served_test.go:225` | secret reference, no credential value (CWE-798) |
| `internal/server/vendor_dcv_served_test.go:348` | secret reference, no credential value (CWE-798) |
| `internal/sshcollection/command_test.go:12` | public host pin, restricted account and vault-reference fixtures contain no credential value (CWE-798). |
| `internal/sshcollection/report_test.go:11` | public host pin, restricted account and vault-reference fixtures contain no credential value (CWE-798). |
| `internal/store/agent_bootstrap_token_test.go:67` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `internal/store/api_token.go:292` | the fixed name of a system actor, not a credential (CWE-798) |
| `internal/store/api_token_revocation_commands.go:60` | SQL column names for an opaque command fence, not a credential. |
| `internal/store/approved_target_fences.go:230` | SQL column identifiers only; this constant contains no credential material. |
| `internal/store/audit_feed_replay_cr1015_test.go:20` | fixture environment locator, not credential bytes |
| `internal/store/decoy_secret_privacy_test.go:33` | a decoy names a fabricated test secret, no credential value (CWE-798) |
| `internal/store/decoy_secret_privacy_test.go:123` | a decoy names a fabricated test secret, no credential value (CWE-798) |
| `internal/store/discovery_secret_move.go:58` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/store/discovery_secret_move.go:61` | SQL column list, no credential (CWE-798) */ `m.finding_id::text, m.secret_name, m.secret_version, m.moved_by, m.moved_at, m.residue, |
| `internal/store/dynamic_secret_lease.go:684` | sealed_credential is a SQL column name, not a hardcoded credential (CWE-798). |
| `internal/store/honey_token.go:78` | SQL column names only; this string contains no credential material. |
| `internal/store/migration_0359_content_test.go:50` | a query naming the hash column; no credential value (CWE-798) |
| `internal/store/migration_0435_content_test.go:50` | a query naming the hash column; no credential value (CWE-798) |
| `internal/store/migration_0673_content_test.go:42` | a statement that reads the test's own rows (CWE-798) |
| `internal/store/privacy_erasure_preparation.go:28` | this is a bounded privacy evidence label, not a credential. |
| `internal/store/privacy_erasure_preparation.go:177` | SQL column identifiers only; this constant contains no credential material. |
| `internal/store/privacy_person_columns.go:316` | names of columns and the reason for each, no credential (CWE-798) |
| `internal/store/secret_migrations.go:223` | SQL column list, no credential (CWE-798) */ `id::text, project, state, digest, plan, accepted_open, created_by, created_at, staged_at, staged_by, |
| `internal/store/secret_projects.go:61` | the word that marks the grant, no credential (CWE-798) |
| `internal/store/secret_rotation_schedule_privacy.go:722` | SQL authority columns are names, not embedded credentials (CWE-798). |
| `internal/store/secret_scoped_sync.go:22` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/store/secret_scoped_sync.go:407` | identifier/constant matching the secret-name heuristic; no credential value present (CWE-798) |
| `internal/store/secret_scoped_sync.go:454` | SQL column list, no credential (CWE-798) |
| `internal/store/secret_static_rotation.go:491` | SQL column list, no credential (CWE-798) */ `tenant_id::text, id::text, tenant_epoch, provider, provider_type, secret_key, old_ref, new_ref, |
| `internal/store/secret_store.go:406` | SQL column identifiers only; this constant contains no credential material. |
| `internal/store/secret_sync_workload_identity.go:236` | SQL column list matching the secret-name heuristic; a query, not a credential (CWE-798) |
| `internal/store/sign_in_checks.go:109` | column names, not a credential (CWE-798) |
| `internal/store/tenant_name_held.go:43` | table names and read queries, not credentials (CWE-798) |
| `internal/store/tenant_unique_names_test.go:19` | table names and reasons, not credentials (CWE-798) |
| `internal/store/upsert_arbiter_race_test.go:239` | an env reference name in a fixture, not a credential (CWE-798) |
| `internal/ticketintake/intake_test.go:127` | TokenRef is a non-secret locator in a deterministic fixture (CWE-798). |
| `internal/ticketintake/intake_test.go:187` | TokenRef is a non-secret locator in a deterministic fixture (CWE-798). |
| `internal/ticketintake/note_test.go:19` | credential reference, no credential value present (CWE-798) |
| `internal/ticketintake/note_test.go:50` | a refused non-reference, not a credential (CWE-798) |
| `internal/ticketintake/note_test.go:90` | credential reference, no credential value present (CWE-798) |
| `internal/ticketintake/status_catalog_test.go:16` | credential reference, no credential value present (CWE-798) |
| `internal/ticketintake/status_catalog_test.go:30` | credential reference, no credential value present (CWE-798) |
| `tools/dodcensus/claims.go:165` | developer-tool constant matching the secret-name heuristic; no credential value (CWE-798) |
| `tools/dodcensus/runtime.go:41` | developer-tool constant matching the secret-name heuristic; no credential value (CWE-798) |
| `tools/trstctllint/keymaterial/keymaterial_test.go:51` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |
| `tools/trstctllint/keymaterial/keymaterial_test.go:87` | fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798) |

### G102 — CWE-? (unmapped rule) (5 sites)

| Location | Reason |
|---|---|
| `internal/cli/access_agent_confine_linux_test.go:55` | the outside listener answers on every address so the test proves the confined command reaches none of them |
| `internal/kmip/pykmip_client_test.go:137` | a test listener the PyKMIP container dials through the Docker host gateway; mutual TLS still applies (CWE-200) |
| `internal/kmip/pykmip_tenants_test.go:97` | a test listener the PyKMIP container dials through the Docker host gateway; mutual TLS still applies (CWE-200) |
| `internal/netconfine/netconfine_linux_test.go:165` | the outside listener answers on every address so the test proves the confined command reaches none of them |
| `internal/server/spire_jwt_authorities_container_test.go:262` | the test's containers reach the served API through the Docker host gateway (CWE-200) |

### G103 — CWE-? (unmapped rule) (89 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/upgrade_windows_service_test.go:338` | the argument of a Windows call (CWE-242) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:343` | the buffer of a Windows call (CWE-242) |
| `internal/agent/secretrender/restrict_windows_test.go:39` | the ACE's trailing SID, as the Windows API lays it out (CWE-242) |
| `internal/agent/workloadapi/attest_darwin.go:65` | getsockopt fills a fixed-size audit token (CWE-242) |
| `internal/agent/workloadapi/attest_darwin.go:121` | proc_info fills the caller's buffer (CWE-242) |
| `internal/crypto/seal/rewrap_locked.go:86` | compare slice addresses only to prove AEAD wrote into protected memory |
| `internal/crypto/secret/foreign_windows.go:23` | caller-owned native allocation remains live through release and native free; only its bounded bytes are borrowed (CWE-242) |
| `internal/crypto/secret/foreign_windows_test.go:26` | exact owned VirtualAlloc page, freed only after wipe/unlock assertions (CWE-242) |
| `internal/crypto/secret/foreign_windows_test.go:36` | exact PSAPI working-set output for the live owned allocation and current process (CWE-242) |
| `internal/crypto/secret/mem_windows.go:40` | VirtualAlloc's committed region, outside the Go heap, released only by free (CWE-242) |
| `internal/crypto/secret/mem_windows.go:84` | the address VirtualAlloc returned for this region (CWE-242) |
| `internal/crypto/secret/mem_windows_test.go:38` | reads the address of the region alloc returned, to check its alignment (CWE-242) |
| `internal/crypto/secret/mem_windows_test.go:45` | the region's address, to query its lock and release state (CWE-242) |
| `internal/crypto/secret/release_completion_darwin_test.go:42` | known owned public-fixture mapping address, used only for metadata. |
| `internal/crypto/secret/release_completion_darwin_test.go:89` | known owned public-fixture mapping address, used only for metadata. |
| `internal/crypto/secret/release_completion_darwin_test.go:151` | exact owned synthetic mapping address for metadata only; no retired bytes are accessed. |
| `internal/crypto/winaccounts/native_windows.go:54` | synchronous native buffer-size query; raw is owned by NetAPI until the caller frees it (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:61` | borrowed read-only view uses NetApiBufferSize-confirmed length, capped at 1 MiB; caller retains and frees the allocation (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:67` | borrowed nonempty NetAPI buffer base; offset arithmetic never becomes a new pointer (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:79` | SDK SID pointer is range checked against the borrowed native allocation before byte decoding (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:86` | SDK UTF-16 pointer is range checked before bounded, terminated public-name decoding (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:97` | local DSROLE basic result pointer for one synchronous SDK call; separately freed below (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:99` | exactly the pointer allocated by DsRoleGetPrimaryDomainInformation, including any partial error result (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:108` | successful local DSROLE basic result guarantees this four-byte prefix; pointer is non-nil and separately freed (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:113` | local SAM public domain-name/SID result, no remote server parameter (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:122` | exact SDK prefix fits the checked allocation; each pointed field is independently bounded (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:155` | local-only paged alias read, fixed SDK scalar/output pointers, bounded preferred reply size (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:183` | SDK array count is checked against the exact allocation before creating a borrowed view (CWE-242) |
| `internal/crypto/winaccounts/native_windows.go:239` | checked USER_INFO_23 allocation; only public name, flags and SID are read (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:62` | aligned locked UTF-16 password buffer, NUL-terminated, wiped and destroyed after synchronous owned fixture calls (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:65` | exact USER_INFO_1 ABI for one uniquely named owned fixture; password remains in a locked byte buffer (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:76` | removes only the exact owned SID membership created by this fixture (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:86` | exact newly created account name after current SID equality check; no wildcard or pre-existing account deletion (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:111` | fixed local alias and exact owned SID, one membership only (CWE-242) |
| `internal/crypto/winaccounts/native_windows_test.go:123` | one correct-password local fixture login; locked password pointer is never converted to a string or argv (CWE-242) |
| `internal/crypto/winaccounts/rotation_native_windows_test.go:44` | live aligned locked UTF-16 password for one synchronous owned USER_INFO_1 fixture creation (CWE-242) |
| `internal/crypto/winaccounts/rotation_native_windows_test.go:46` | local-only uniquely named test user; locked secret never becomes a string, file or argv (CWE-242) |
| `internal/crypto/winaccounts/rotation_native_windows_test.go:58` | removes only the exact owned SID membership this fixture added (CWE-242) |
| `internal/crypto/winaccounts/rotation_native_windows_test.go:68` | deletes only the newly created name after current SID equality; never a wildcard or pre-existing account (CWE-242) |
| `internal/crypto/winaccounts/rotation_native_windows_test.go:90` | localized built-in alias, single exact owned local SID, no domain account or unrelated membership (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:42` | local-only public password policy result, freed below; no secret or remote target (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:50` | exact USER_MODALS_INFO_0 prefix fits NetApiBufferSize-checked native allocation (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:51` | local-only public lockout policy result with SDK level 3 and owned output pointer (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:59` | exact USER_MODALS_INFO_3 prefix fits the checked allocation; read-only scalar fields (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:113` | exact USER_INFO_4 ABI in checked allocation; only public identity/flags/counters are accessed, never Password (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:174` | synchronous Windows call with two locked, terminated UTF-16 buffers and verified local names (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:205` | aligned locked UTF-16 byte buffer, terminated and borrowed through Use for the synchronous SDK call (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:207` | local-only password field, fixed SDK level, exact preflighted public account name; no flags, membership, shell or remote target (CWE-242) |
| `internal/crypto/winaccounts/rotation_windows.go:240` | one bounded local-SAM LOGON_NETWORK authentication, which does not cache credentials; live locked password bytes only (CWE-242) |
| `internal/crypto/windependents/automation_native_windows_test.go:47` | exact PSAPI output for the current process and live locked owned BSTR, no material is copied (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:53` | owned native BSTR allocator length, wiped in views no larger than 1 MiB before SysFreeString; no password string (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:92` | owned SysAllocStringLen or COM BSTR, native length capped below 1 Mi UTF-16 units and locked before private use (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:130` | public-only UTF-16 input stays alive through the synchronous native allocation; passwords use a separate locked path (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:188` | SDK EXCEPINFO deferred callback receives its live exact output struct; all returned strings are wiped without logging (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:211` | two allowlisted local native identifiers and sized SDK GUID output, no caller-selected COM class (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:216` | allowlisted local native class, exact IDispatch IID and native interface output, released in the same apartment (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:270` | exact live native VARIANT layout; native allocator clears non-text result ownership, text is wiped separately (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:286` | live fixed IDispatch vtable, public method name, sized GUID/DISPID outputs and one bounded name (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:310` | exact IDispatch ABI, at most 16 reversed typed arguments and live sized result/exception outputs; password BSTR lease remains locked (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:332` | QueryInterface on the live returned IUnknown, exact IDispatch IID and sized output; VariantClear below releases the original reference (CWE-242) |
| `internal/crypto/windependents/automation_windows.go:415` | QueryInterface on the live returned IUnknown, exact IDispatch IID and sized output; VariantClear releases the original reference (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:135` | SDK USER_INFO_1 points only to the owned public name and live locked password buffer (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:138` | exact SDK USER_INFO_1 and output scalar for a synchronous local test-account creation; password stays locked (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:144` | exact name of the successfully created test-owned account; no enumeration or global cleanup (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:169` | exact newly created test SID added to the native Users group; deletion removes only its own membership (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:197` | sized SDK LSA_OBJECT_ATTRIBUTES and handle output; local policy only for test-owned SID rights (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:206` | live native owned-account SID and length-framed public LSA right; synchronous local API (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:212` | sized SDK LSA_OBJECT_ATTRIBUTES and handle output; local policy only for test-owned SID rights (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:218` | exact test-owned account SID and the single right this fixture added, with all-rights deletion disabled (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:231` | SDK USER_INFO_1003 borrows the live locked UTF-16 predecessor/successor buffer (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:233` | exact test-owned user, SDK level 1003 and live locked UTF-16 password; no password string or file (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:247` | one bounded sign-in for the test-owned local account using a live locked UTF-16 password and token output (CWE-242) |
| `internal/crypto/windependents/services_native_windows_test.go:343` | exact new fixture service and live locked initial UTF-16 credential; only owned service is created (CWE-242) |
| `internal/crypto/windependents/services_windows.go:65` | owned nonempty native query buffer address; only offset arithmetic, never converted back to a pointer (CWE-242) |
| `internal/crypto/windependents/services_windows.go:66` | SDK-returned UTF-16 pointer is range/alignment/termination checked against the owned buffer before a byte view (CWE-242) |
| `internal/crypto/windependents/services_windows.go:75` | exact SDK status struct size and lifetime for a synchronous local status call (CWE-242) |
| `internal/crypto/windependents/services_windows.go:99` | page-aligned locked 8 KiB SDK-bounded query buffer exceeds the struct and remains alive through all bounded field reads (CWE-242) |
| `internal/crypto/windependents/services_windows.go:218` | SDK count is bounded by both returned-buffer capacity and total census before creating the native entry view (CWE-242) |
| `internal/crypto/windependents/services_windows.go:283` | password pointer borrows the locked UTF-16 buffer through Use; frozen account pointer stays in the live locked query buffer (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:33` | fixed local scheduler channel; live UTF-16 public path and native handle (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:40` | exact 16-byte EVT_VARIANT output and size for the fixed Enabled property (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:58` | owned nonempty bounded native render buffer; only checked offset arithmetic (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:143` | complete SID revision/subauthority length is checked inside the live owned render buffer (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:187` | eight fixed metadata-only XPath selectors, live through synchronous context creation (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:202` | owned locked 64 KiB buffer and sized metadata-only EVT_VARIANT outputs (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:206` | exact eight 16-byte native variants validated against returned property count and buffer length (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:257` | validated GUID/fixed schema structured query, local channel only, used and closed on this OS thread (CWE-242) |
| `internal/crypto/windependents/task_events_windows.go:274` | fixed 16-handle output array, zero wait and sized count; every returned native event is closed (CWE-242) |
| `internal/netconfine/netconfine_linux.go:253` | prctl takes the filter program by address (CWE-242) |

### G104 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/crypto/deviceattesttest/smartcardhsm.go:137` | a P-256 key the stand-in generated always encodes |

### G107 — CWE-88 Argument injection (variable URL request) (15 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/bootstrap_token_test.go:609` | loopback-only assembled test listener (CWE-918) |
| `ee/auditcompliance/protected_archive_minio_fixture_test.go:55` | loopback URL of the container this test started (CWE-88) |
| `ee/auditcompliance/report_object_lock_minio_served_test.go:58` | loopback URL of the container this test started (CWE-88) |
| `internal/crypto/ctlog/sct_test.go:27` | loopback test log (CWE-918) |
| `internal/crypto/ctlog/sct_test.go:45` | loopback test log (CWE-918) |
| `internal/objectstore/minio_lock_test.go:56` | loopback URL of the container this test started (CWE-88) |
| `internal/protocols/scep/profile_routes_test.go:106` | test drives its own local server URL (CWE-88) |
| `internal/server/adcs_revoke_relay_served_test.go:305` | the test's own CA stand-in (CWE-918). |
| `internal/server/adcs_rogue_revoke_served_test.go:117` | the test's own CA stand-in (CWE-918). |
| `internal/server/ca_hierarchy_pqc_served_test.go:54` | the served test harness URL |
| `internal/server/ca_hierarchy_pqc_served_test.go:56` | the served test harness URL |
| `internal/server/ca_hierarchy_pqc_served_test.go:167` | served test harness URL |
| `internal/server/license_entitlement_test.go:77` | fixed localhost-only assembled-test server (CWE-918) |
| `internal/server/mcp_authorization_keycloak_test.go:286` | the lab container's own loopback URL (CWE-88) |
| `internal/server/pam_gateway_aws_served_test.go:108` | the test-owned loopback tunnel (CWE-918) |

### G110 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/server/large_answers_test.go:105` | decompresses the test's own body (CWE-409) |

### G112 — CWE-400 Uncontrolled resource consumption (slowloris) (27 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/bootstrap_token_test.go:482` | local test listener owned and torn down by the test (CWE-400) |
| `cmd/trstctl-agent/role_grant_renewal_test.go:67` | local test listener owned and torn down by the test (CWE-400) |
| `cmd/trstctl/healthprobe_test.go:31` | local test listener owned and torn down by the test (CWE-400) |
| `internal/agent/http_enroll_test.go:192` | local test listener owned and torn down by the test (CWE-400) |
| `internal/crypto/mtls/hybrid_group_test.go:31` | local test listener owned and torn down by the test (CWE-400) |
| `internal/crypto/mtls/reload_test.go:95` | loopback test listener torn down by the test (CWE-400) |
| `internal/crypto/mtls/server_test.go:152` | local test listener owned and torn down by the test (CWE-400) |
| `internal/crypto/mtls/server_test.go:215` | local test listener owned and torn down by the test (CWE-400) |
| `internal/crypto/mtls/server_test.go:289` | local test listener owned and torn down by the test (CWE-400) |
| `internal/server/ca_compromise_served_test.go:270` | loopback fixture is closed below (CWE-400) |
| `internal/server/ca_switch_from_vendor_served_test.go:111` | loopback fixture closed below (CWE-400) |
| `internal/server/ca_switch_served_test.go:85` | loopback fixture closed by its stop func (CWE-400) |
| `internal/server/ca_switch_to_vendor_served_test.go:89` | loopback fixture closed by its stop func (CWE-400) |
| `internal/server/closed_loop_served_test.go:73` | loopback fixture closed below (CWE-400) |
| `internal/server/dod_parent_substrate_bridge_runtime_test.go:183` | local test listener owned and torn down by the test (CWE-400) |
| `internal/server/endpoint_traffic_served_test.go:74` | loopback fixture closed below (CWE-400) |
| `internal/server/evaluate_incident_served_test.go:63` | loopback fixture is closed below (CWE-400) |
| `internal/server/evaluate_served_test.go:70` | loopback fixture is closed below (CWE-400) |
| `internal/server/host_agent_remote_served_test.go:310` | loopback fixture is closed below (CWE-400) |
| `internal/server/host_agent_remote_served_test.go:548` | loopback fixture closed below (CWE-400) |
| `internal/server/host_renewal_heal_served_test.go:121` | loopback fixture is closed below (CWE-400) |
| `internal/server/incident_fleet_reissuance_served_test.go:443` | loopback test fixture is explicitly closed (CWE-400) |
| `internal/server/installation_confirmation_served_test.go:70` | loopback fixture is closed below (CWE-400) |
| `internal/server/migration_appliance_served_test.go:115` | loopback fixture closed below (CWE-400) |
| `internal/server/migration_run_served_test.go:99` | loopback fixture is closed below (CWE-400) |
| `internal/server/migration_run_served_test.go:548` | loopback fixture is closed below (CWE-400) |
| `internal/server/serve_test.go:21` | local test listener owned and torn down by the test (CWE-400) |

### G115 — CWE-190 Integer overflow or wraparound (740 sites)

| Location | Reason |
|---|---|
| `clients/signing/cmd/trstctl-ksp-register/cng_windows.go:81` | NTSTATUS and SECURITY_STATUS are 32-bit values |
| `clients/signing/ksp/module.go:369` | RSA and P-256 key sizes fit 32 bits |
| `clients/signing/ksp/module.go:631` | RSA sizes fit 32 bits |
| `clients/signing/ksp/module.go:722` | a signature length fits 32 bits |
| `cmd/trstctl-agent/main.go:768` | the MaxUint32 check above proves the narrowing is exact (CWE-190). |
| `cmd/trstctl-signer/offline_pcas.go:179` | Count equals len(Records) above: nonnegative and bounded by the 4 MiB input (CWE-190). |
| `cmd/trstctl-signer/offline_pcas.go:265` | i is a slice index bounded by the 4 MiB input (CWE-190). |
| `cmd/trstctl/admin_key_backup.go:115` | descriptor owned by the process and consumed by the terminal API (CWE-190) |
| `cmd/trstctl/offboard_every_table_test.go:50` | a TCP port fits (CWE-190) |
| `cmd/trstctl/person_decisions_test.go:60` | a TCP port fits (CWE-190) |
| `deploy/helm/helm_test.go:1997` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `ee/accessreviews/events.go:283` | bounded by MaxInt64 above. |
| `ee/appliancehsm/events.go:199` | bounded by MaxInt64 above. |
| `ee/auditcompliance/retention.go:328` | event sequence/count fits int64 by construction; bounded by the log (CWE-190) |
| `ee/billing/issuance_counters.go:69` | the remainder is below n, which is an int (CWE-190) |
| `ee/billing/tickets.go:231` | the remainder is below len(pairs), which is an int (CWE-190) |
| `ee/enterpriseauth/ntlm_test.go:43` | test fixture values are a few bytes long (CWE-190) |
| `ee/enterpriseauth/ntlm_test.go:67` | the test response is far below 64 KiB (CWE-190) |
| `ee/enterpriseauth/ntlm_test.go:68` | the test response is far below 64 KiB (CWE-190) |
| `ee/federation/checkpoints.go:91` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `ee/federation/checkpoints.go:149` | event sequence fits int64 by construction; the stored value is a JSON number read back as uint64 (CWE-190) |
| `ee/federation/checkpoints.go:171` | event sequence fits int64 by construction (CWE-190) |
| `ee/governance/misuse/api.go:272` | bounded by MaxInt64 above (CWE-190) |
| `ee/governance/misuse/api.go:284` | a projected event sequence is positive (CWE-190) |
| `ee/governance/misuse/incident.go:100` | bounded by MaxInt64 above. |
| `ee/governance/misuse/misuse.go:155` | event sequences fit int64 (CWE-190) |
| `ee/governance/misuse/misuse.go:317` | a projected event sequence is positive (CWE-190) |
| `ee/governance/misuse/policy.go:122` | bounded by MaxInt64 above. |
| `ee/kms/awskms/awskms_test.go:93` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `ee/kms/awskms/awskms_test.go:111` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `ee/kms/pkcs11/pkcs11_test.go:44` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `ee/kms/wrapadapter/adapter.go:330` | bounded by the check above (CWE-190) |
| `ee/managedkeys/provider_dates_e2e_test.go:276` | port is checked to be 1..65535 above (CWE-190) |
| `ee/policyfleet/events.go:146` | bounded by MaxInt64 above. |
| `ee/policyfleet/worker.go:55` | a log position is far below MaxInt64. |
| `ee/silo/lanedrill_test.go:140` | bounds-checked to [1, MaxUint16] above (CWE-190) |
| `internal/accessrules/risk.go:885` | v is at most unicode.MaxRune, checked on the line above (CWE-190) |
| `internal/adcsforests/events.go:290` | bounded by MaxInt64 above. |
| `internal/agent/accessgateway/cr004_pg_encoding_test.go:84` | fixed test packet is well below the PostgreSQL wire length limit |
| `internal/agent/accessgateway/kubernetes.go:254` | bounded by len(p) (CWE-190) |
| `internal/agent/accessgateway/kubernetes.go:262` | take is non-negative (CWE-190) |
| `internal/agent/accessgateway/kubernetes_test.go:24` | a 7-bit length below 126 (CWE-190) |
| `internal/agent/accessgateway/kubernetes_test.go:27` | under 1<<16 (CWE-190) |
| `internal/agent/accessgateway/kubernetes_test.go:30` | a payload length, never negative (CWE-190) |
| `internal/agent/accessgateway/mongo.go:97` | a request id is its two's-complement bits (CWE-190) |
| `internal/agent/accessgateway/mongo.go:98` | a request id is its two's-complement bits (CWE-190) |
| `internal/agent/accessgateway/mongo.go:99` | an op code is a small constant (CWE-190) |
| `internal/agent/accessgateway/mongo.go:179` | bounded by the message it came from (CWE-190) |
| `internal/agent/accessgateway/mongo.go:390` | a BSON datetime's two's-complement bits (CWE-190) |
| `internal/agent/accessgateway/mongocommand.go:120` | request ID's two's-complement bits (CWE-190) |
| `internal/agent/accessgateway/mysql.go:591` | bounded by mysqlMaxLenenc just above (CWE-190) |
| `internal/agent/accessgateway/mysql_test.go:44` | the 3-byte little-endian packet length (CWE-190) |
| `internal/agent/accessgateway/mysql_test.go:47` | test strings are under 251 bytes (CWE-190) |
| `internal/agent/accessgateway/mysql_test.go:74` | one short ERR packet (CWE-190) |
| `internal/agent/accessgateway/mysqlcommand.go:185` | bounded 24-bit packet length (CWE-190) |
| `internal/agent/accessgateway/mysqlcommand.go:186` | high byte of bounded 24-bit packet length (CWE-190) |
| `internal/agent/accessgateway/pgrecord.go:230` | the wire field is a signed length (-1 is NULL) (CWE-190) |
| `internal/agent/accessgateway/pgrecord_test.go:22` | test rows are small (CWE-190) |
| `internal/agent/accessgateway/pgrecord_test.go:24` | test values are small (CWE-190) |
| `internal/agent/accessgateway/postgres.go:170` | gateway-built messages are small (CWE-190) |
| `internal/agent/accessgateway/sftp_test.go:17` | test packets are small (CWE-190) |
| `internal/agent/accessgateway/sftp_test.go:21` | test strings are small (CWE-190) |
| `internal/agent/decoy/watch_linux.go:117` | the kernel's signed file descriptor field (CWE-190) |
| `internal/agent/decoy/watch_linux.go:118` | the kernel's signed process ID field (CWE-190) |
| `internal/agent/decoy/watch_linux.go:149` | a watch descriptor the kernel numbers from 1 (CWE-190) |
| `internal/agent/decoy/watch_linux.go:169` | the kernel's signed watch descriptor field (CWE-190) |
| `internal/agent/decoy/watch_linux.go:194` | a file descriptor this process opened (CWE-190) |
| `internal/agent/desktop/server.go:553` | k is at most chunk (4096) (CWE-190) |
| `internal/agent/desktop/server.go:591` | the target's text is bounded by rdp.MaxClipboard (CWE-190) |
| `internal/agent/listenersessions/proc.go:133` | parsed with a 16-bit bound |
| `internal/agent/listenersessions/proc.go:139` | parsed with a 16-bit bound |
| `internal/agent/listenersessions/proc.go:217` | parsed with a 63-bit bound |
| `internal/agent/observe/aggregate_eviction_test.go:13` | test index stays below 65536 (CWE-190) |
| `internal/agent/observe/capture_linux.go:34` | snaplen is a small configured frame size |
| `internal/agent/observe/capture_linux.go:39` | bounded by the check above; MaxWatchedPorts keeps it to tens (CWE-190) |
| `internal/agent/observe/closed_flow_test.go:100` | the test's client index fits three bytes (CWE-190) |
| `internal/agent/observe/closed_flow_test.go:115` | small positive test counts (CWE-190) |
| `internal/agent/observe/flows.go:297` | TCP sequence numbers wrap; the difference read as a signed 32-bit distance is RFC 1982 serial arithmetic (CWE-190) |
| `internal/agent/observe/flows.go:323` | one segment's payload is under 64 KiB, and sequence numbers wrap mod 2^32 by design (CWE-190) |
| `internal/agent/observe/flows.go:345` | RFC 1982 serial arithmetic on wrapping sequence numbers (CWE-190) |
| `internal/agent/observe/flows.go:374` | RFC 1982 serial arithmetic on wrapping sequence numbers (CWE-190) |
| `internal/agent/observe/flows.go:380` | a held payload is under MaxDirectionBytes, and sequence numbers wrap by design (CWE-190) |
| `internal/agent/observe/flows_test.go:23` | bounded test packet length (CWE-190) |
| `internal/agent/observe/flows_test.go:62` | bounded test fixture length (CWE-190) |
| `internal/agent/observe/fragments_test.go:75` | fixture lengths fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:77` | fixture offsets fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:103` | fixture lengths fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:146` | fixture lengths fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:149` | fixture offsets fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:189` | fixture ids fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:203` | fixture ids fit (CWE-190) |
| `internal/agent/observe/fragments_test.go:271` | small loop index (CWE-190) |
| `internal/agent/observe/pcap_test.go:79` | bounded test fixture length (CWE-190) |
| `internal/agent/observe/pcapng.go:213` | sec is bounded above and nsec is under 1e9 (CWE-190) |
| `internal/agent/observe/pcapng_test.go:111` | a bounded test block (CWE-190) |
| `internal/agent/observe/pcapng_test.go:113` | a bounded test block (CWE-190) |
| `internal/agent/observe/pcapng_test.go:126` | a bounded test frame (CWE-190) |
| `internal/agent/observe/pcapng_test.go:127` | a bounded test frame (CWE-190) |
| `internal/agent/observe/pcapng_test.go:157` | a bounded test block (CWE-190) |
| `internal/agent/observe/pcapng_test.go:215` | a bounded test block (CWE-190) |
| `internal/agent/observe/pcapng_test.go:216` | a bounded test block (CWE-190) |
| `internal/agent/observe/pcapng_test.go:243` | an option length is 16 bits (CWE-190) |
| `internal/agent/observe/portfilter.go:81` | depth is at most maxVLANTags (CWE-190) |
| `internal/agent/observe/portfilter.go:87` | depth is at most maxVLANTags (CWE-190) |
| `internal/agent/observe/portfilter.go:134` | a forward jump inside this fixed program, under 255 instructions at MaxWatchedPorts (CWE-190) |
| `internal/agent/observe/portfilter.go:138` | a forward jump inside this fixed program (CWE-190) |
| `internal/agent/observe/resync.go:32` | RFC 1982 serial arithmetic on wrapping sequence numbers (CWE-190) |
| `internal/agent/observe/resync.go:59` | at is under MaxDirectionBytes, and sequence numbers wrap by design (CWE-190) |
| `internal/agent/observe/resync.go:62` | a held payload is under MaxDirectionBytes; RFC 1982 serial arithmetic (CWE-190) |
| `internal/agent/observe/resync.go:112` | RFC 1982 serial arithmetic (CWE-190) |
| `internal/agent/observe/resync_test.go:116` | a bounded test frame (CWE-190) |
| `internal/agent/observe/resync_test.go:140` | a bounded test segment (CWE-190) |
| `internal/agent/observe/resync_test.go:144` | a bounded test offset (CWE-190) |
| `internal/agent/observe/resync_test.go:182` | a bounded test record (CWE-190) |
| `internal/agent/observe/resync_test.go:185` | a bounded test message (CWE-190) |
| `internal/agent/observe/sketch.go:30` | LeadingZeros64 is at most 64 (CWE-190) |
| `internal/agent/observe/upgrade_test.go:18` | bounded test fixture lengths (CWE-190) |
| `internal/agent/observe/upgrade_test.go:24` | bounded test fixture lengths (CWE-190) |
| `internal/agent/observe/upgrade_test.go:36` | bounded test fixture length (CWE-190) |
| `internal/agent/observe/upgrade_test.go:41` | bounded test fixture lengths (CWE-190) |
| `internal/agent/observe/upgrade_test.go:43` | bounded test fixture lengths (CWE-190) |
| `internal/agent/observe/upgrade_test.go:49` | bounded test fixture lengths (CWE-190) |
| `internal/agent/observe/wire_test.go:14` | big-endian packing of bounded test lengths (CWE-190) |
| `internal/agent/observe/wire_test.go:15` | big-endian packing of bounded test lengths (CWE-190) |
| `internal/agent/observe/wire_test.go:18` | test vectors are under 256 bytes (CWE-190) |
| `internal/agent/observe/wire_test.go:140` | bounded test fixture length (CWE-190) |
| `internal/agent/observe/wire_test.go:147` | bounded test fixture length (CWE-190) |
| `internal/agent/relay/adcsscan_wire_test.go:271` | this fixed fixture is 40 bytes, below MaxUint16 (CWE-190). |
| `internal/agent/relay/adcsscan_wire_test.go:283` | this fixed fixture is below MaxUint16 (CWE-190). |
| `internal/agent/relay/keycopy_device_test.go:56` | a user id is not negative |
| `internal/agent/relay/keycopy_device_test.go:124` | a user id is not negative |
| `internal/agent/relay/keycopy_wire_test.go:89` | a user id is not negative |
| `internal/agent/relay/rollout_paloalto_test.go:26` | a user id is not negative |
| `internal/agent/relay/rollout_test.go:442` | a user id is not negative |
| `internal/agent/relay/rollout_test.go:578` | a user id is not negative |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:51` | a uid fits uint32 (CWE-190) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:170` | a uid fits uint32 (CWE-190) |
| `internal/agent/sessionobserve/observer_linux_test.go:220` | a user ID fits in 32 bits on Linux (CWE-190) |
| `internal/agent/sessionobserve/session.go:92` | a signed C field read back as signed (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:15` | big-endian packing of bounded test lengths (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:16` | big-endian packing of bounded test lengths (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:19` | test vectors are under 256 bytes (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:81` | test payloads are small (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:83` | the C field is signed (CWE-190) |
| `internal/agent/sessionobserve/session_test.go:148` | small test offsets (CWE-190) |
| `internal/agent/sshkrl/revocations_test.go:167` | test fixture strings are a few bytes, far under the uint32 bound |
| `internal/agent/workloadapi/attest_linux.go:88` | device numbers are opaque identifiers compared for equality (CWE-190) |
| `internal/agentid/revoke/c0543_directive_watermark_test.go:58` | a test value far below MaxInt64 (CWE-190) |
| `internal/agentid/revoke/c0543_directive_watermark_test.go:184` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/api/application_secret_approval.go:468` | ApplicationSecretApprovalBinding just proved the version is positive (CWE-190). |
| `internal/api/c0543_response_views.go:38` | an event sequence is positive (CWE-190) |
| `internal/api/c0543_response_views.go:61` | bounded above (CWE-190) |
| `internal/api/c0543_slice_views_test.go:214` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/api/machine_sessions_served_test.go:65` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/api/notifications_helpers_test.go:219` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/api/pki_rules.go:487` | a stored rule version is positive (CWE-190) |
| `internal/api/secretjson.go:173` | rune already range-checked below 0x20 before hex packing (CWE-190) |
| `internal/api/vault_compat_complete.go:897` | DER length of a public key, far under the uint32 bound (CWE-190) |
| `internal/approvalauthority/bypass_test.go:61` | short test values (CWE-190) |
| `internal/approvalauthority/bypass_test.go:83` | the time is positive (CWE-190) |
| `internal/approvalauthority/client.go:90` | an index of a short list (CWE-190) |
| `internal/attest/tpmquote/tpmquote.go:70` | a challenge is at most a few hundred bytes (CWE-190) |
| `internal/audit/archived_boundary_ref_test.go:19` | a reference is below 2^53 (CWE-190) |
| `internal/audit/archived_boundary_ref_test.go:54` | references are below 2^53 (CWE-190) |
| `internal/audit/audit.go:212` | event sequence/count fits int64 by construction; bounded by the log (CWE-190) |
| `internal/audit/compare_test.go:222` | small counts of a test (CWE-190) |
| `internal/audit/compare_test.go:225` | small counts of a test (CWE-190) |
| `internal/audit/compare_test.go:351` | small counts of a test (CWE-190) |
| `internal/audit/history.go:439` | below one billion (CWE-190) |
| `internal/audit/history.go:446` | a count of entries (CWE-190) |
| `internal/audit/history.go:502` | one event is bounded far below 4 GiB (CWE-190) |
| `internal/audit/history.go:517` | a record is far below 4 GiB (CWE-190) |
| `internal/audit/history.go:530` | a catalog of event types (CWE-190) |
| `internal/audit/history.go:539` | a tenant has few keys (CWE-190) |
| `internal/audit/history.go:552` | i is at or past first (CWE-190) |
| `internal/audit/history_query.go:138` | a slice index (CWE-190) |
| `internal/audit/retention_checkpoint.go:62` | seq is at most MaxInt64 (CWE-190) |
| `internal/audit/retention_checkpoint.go:83` | BoundaryRef is at most MaxInt64 (CWE-190) |
| `internal/audit/retention_checkpoint.go:91` | DecodeRef returns a positive value (CWE-190) |
| `internal/auditarchive/reader.go:90` | verified bundle ends at the positive int count (CWE-190) |
| `internal/auditarchive/reader.go:119` | bounded by the int count above (CWE-190) |
| `internal/auditarchive/reader.go:153` | positive count checked first (CWE-190) |
| `internal/backup/backup.go:177` | record counts bounded by the event log; fits both int and uint64 (CWE-190) |
| `internal/backup/backup.go:724` | receiptIndex starts at zero and is bounded by len(affectedOrder) above (CWE-190). |
| `internal/backup/backup.go:1019` | record counts bounded by the event log; fits both int and uint64 (CWE-190) |
| `internal/backup/postgres_state.go:363` | records starts at zero and advances only for exported rows; it cannot be negative (CWE-190) |
| `internal/cli/doctor/doctor_test.go:41` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/cli/ssh_krl_host_job_test.go:50` | this test uses small version numbers only (CWE-190) |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:26` | test SID inputs have at most 255 sub-authorities (CWE-190). |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:28` | ParseUint limits authority to 48 bits and this loop emits one byte at a time (CWE-190). |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:33` | deterministic test SIDs keep the object ACE below MaxUint16 (CWE-190). |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:53` | test call sites pass a bounded literal ACE set (CWE-190). |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:69` | ParseUint bounds revision to 8 bits and the test SID grammar caps sub-authorities at 255 (CWE-190). |
| `internal/clusterfuzz/internal_discovery_adcs_adcs/fuzz_test.go:71` | ParseUint bounds authority to 48 bits and this loop emits one byte at a time (CWE-190). |
| `internal/cmdbsync/events.go:211` | bounded by MaxInt64 above. |
| `internal/connector/confined_file_unix.go:23` | the link count is never negative (CWE-190) |
| `internal/connector/wasm/host/host.go:160` | a wasm32 address, bounded by math.MaxUint32 just above (CWE-190). |
| `internal/crypto/argon2id.go:86` | length of a stored KDF hash, far under the uint32 bound (CWE-190) |
| `internal/crypto/bcfks/bcfks.go:302` | splitting a UTF-16 code unit into its two bytes (CWE-190) |
| `internal/crypto/bcfks/bcfks.go:324` | the CCM length field size L is 2..8 (CWE-190) |
| `internal/crypto/bcfks/bcfks.go:327` | one byte of a bounded block counter (CWE-190) |
| `internal/crypto/bcfks/bcfks.go:341` | flags from a bounded tag length and L (CWE-190) |
| `internal/crypto/bcfks/bcfks.go:344` | one byte of the bounded message length (CWE-190) |
| `internal/crypto/composite.go:157` | len(ctx) was checked to be at most 255 just above (CWE-190) |
| `internal/crypto/ctlog/ctlogtest/ctlogtest.go:349` | test-support package compiled only into test binaries (CWE-190) |
| `internal/crypto/ctlog/ctlogtest/ctlogtest.go:366` | test-support package compiled only into test binaries (CWE-190) |
| `internal/crypto/ctlog/ctlogtest/signing.go:194` | a positive test clock offset (CWE-190) |
| `internal/crypto/ctlog/merkle.go:58` | non-negative checked above (CWE-190) |
| `internal/crypto/ctlog/merkle.go:95` | non-negative checked above (CWE-190) |
| `internal/crypto/ctlog/sct.go:263` | RFC 6962 16-bit fields; callers bound v (CWE-190) |
| `internal/crypto/ctlog/sct.go:267` | byte extraction from a fixed-width value (CWE-190) |
| `internal/crypto/ctlog/sct.go:277` | bounded to 24 bits above (CWE-190) |
| `internal/crypto/deviceattest/c0479_cvc_roles_test.go:95` | fixture bodies are a few bytes, far under 128 (CWE-190) |
| `internal/crypto/deviceattest/cvc.go:344` | oidLen is checked to be 1..127 above (CWE-190) |
| `internal/crypto/deviceattesttest/smartcardhsm.go:167` | each value is one decimal digit (CWE-190) |
| `internal/crypto/deviceattesttest/smartcardhsm.go:173` | a CV tag is at most two bytes (CWE-190) |
| `internal/crypto/deviceattesttest/smartcardhsm.go:175` | a one-byte tag (CWE-190) |
| `internal/crypto/deviceattesttest/smartcardhsm.go:183` | a stand-in element is under 64 KiB (CWE-190) |
| `internal/crypto/jks/bounds.go:48` | clamped to the file length plus one (CWE-190) |
| `internal/crypto/jks/bounds.go:82` | clamped to the file length plus one (CWE-190) |
| `internal/crypto/jose/tokenkey.go:465` | n counts the eight-byte blocks of one key and j is at most 5 (CWE-190) |
| `internal/crypto/mongosignin/bson.go:53` | command strings are short (CWE-190) |
| `internal/crypto/mongosignin/bson.go:63` | SASL payloads are short (CWE-190) |
| `internal/crypto/mongosignin/bson.go:74` | a BSON int32 is its two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/bson.go:77` | a BSON int64 is its two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/bson.go:81` | a command document is short (CWE-190) |
| `internal/crypto/mongosignin/bson.go:194` | a BSON int32's two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/bson.go:196` | a BSON int64's two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/mongosignin.go:329` | a message length is bounded by its reader (CWE-190) |
| `internal/crypto/mongosignin/mongosignin.go:330` | a request id is its two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/mongosignin.go:331` | a request id is its two's-complement bits (CWE-190) |
| `internal/crypto/mongosignin/mongosignin.go:332` | an op code is a small constant (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:132` | the 3-byte little-endian length of a payload checked above (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:194` | the capability flags' lower half (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:197` | the capability flags' upper half (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:475` | bounded by maxLenenc just above (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:488` | a one-byte length below 251 (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:490` | a two-byte length below 1<<16 (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:492` | the three bytes of a value under 1<<24 (CWE-190) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:494` | a length, never negative (CWE-190) |
| `internal/crypto/permute.go:27` | both halves are masked to 26 bits (CWE-190) |
| `internal/crypto/pfx/certonly.go:209` | r is at most 0xFFFF here, so its two bytes are exact (CWE-190) |
| `internal/crypto/pfx/certonly.go:221` | id is the KDF purpose, 1 to 3 (CWE-190) |
| `internal/crypto/pfx/certonly.go:257` | RFC 7292 B.2 adds modulo 2^(8v): keeping the low byte and carrying is the algorithm (CWE-190) |
| `internal/crypto/pfx/certonly.go:435` | pad is at most the block size (CWE-190) |
| `internal/crypto/pfx/rc2.go:55` | 255 modulo a power of two up to 256 fits a byte (CWE-190) |
| `internal/crypto/pgsignin/pgsignin.go:157` | a startup message is a few hundred bytes (CWE-190) |
| `internal/crypto/pgsignin/pgsignin.go:338` | a SCRAM client-first message is under 100 bytes (CWE-190) |
| `internal/crypto/pgsignin/pgsignin.go:396` | sign-in messages are bounded and small (CWE-190) |
| `internal/crypto/pgsignin/pgsignin_test.go:102` | a fake server's messages are a few bytes (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:108` | the token length was checked against the datagram above (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:118` | the length was checked against the datagram above (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:122` | the length was checked against the datagram above (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:169` | one byte of the packet number (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:201` | a connection ID of at most 20 bytes (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:242` | a key length of at most 32 bytes (CWE-190) |
| `internal/crypto/quicinitial/quicinitial.go:243` | a label of under 32 bytes (CWE-190) |
| `internal/crypto/rdp/desktop.go:241` | len(text) is at most MaxClipboard (CWE-190) |
| `internal/crypto/seal/generation.go:201` | bounded to maxUint16Value by the guard above (CWE-190) |
| `internal/crypto/seal/seal.go:120` | slice lengths cannot exceed uint64. |
| `internal/crypto/seal/seal.go:123` | slice lengths cannot exceed uint64. |
| `internal/crypto/seal/seal.go:259` | bounded to maxUint16Value by the check above (CWE-190) |
| `internal/crypto/seal/seal.go:609` | validateDomain above caps the length at maxUint16Value (CWE-190) |
| `internal/crypto/seal/seal.go:610` | bounded to maxUint16Value by the guard above (CWE-190) |
| `internal/crypto/sign_content.go:245` | below before, which is bounded above (CWE-190) |
| `internal/crypto/sign_content.go:251` | bounded validity window (CWE-190) |
| `internal/crypto/signauth.go:102` | enum purpose and bounded message length framing (CWE-190) |
| `internal/crypto/signauth.go:112` | enum purpose and bounded message length framing (CWE-190) |
| `internal/crypto/ssh.go:78` | certificate validity epoch seconds; non-negative by validation (CWE-190) |
| `internal/crypto/ssh.go:79` | certificate validity epoch seconds; non-negative by validation (CWE-190) |
| `internal/crypto/ssh_krl_reset.go:46` | a Unix time checked positive by the caller (CWE-190) |
| `internal/crypto/ssh_krl_reset.go:75` | checked positive above (CWE-190) |
| `internal/crypto/ssh_krl_reset.go:95` | bounded above (CWE-190) |
| `internal/crypto/ssh_krl_sign.go:144` | a key or signature, far under the uint32 bound (CWE-190) |
| `internal/crypto/sshgateway/guard_test.go:18` | bounded by MaxExecCommandBytes (CWE-190) |
| `internal/crypto/sshgateway/sshgateway.go:96` | an OpenSSH certificate's valid-before is a Unix time (CWE-190) |
| `internal/crypto/sshgateway/sshgateway_test.go:123` | present-day Unix times are positive (CWE-190) |
| `internal/crypto/sshkeys/certificate.go:112` | clamped to maxCertificateUnix above (CWE-190) |
| `internal/crypto/sshkeys/property_test.go:37` | generator bounds the value to 0..2 (CWE-190) |
| `internal/crypto/sshkeys/property_test.go:40` | generator bounds the value to 0..3 (CWE-190) |
| `internal/crypto/sshkeys/property_test.go:114` | generator bounds the value to one byte (CWE-190) |
| `internal/crypto/sshkeys/property_test.go:117` | generator bounds the value to 0..2 (CWE-190) |
| `internal/crypto/tenant_sign_approval.go:54` | a Unix time checked positive by the caller (CWE-190) |
| `internal/crypto/tenant_sign_approval.go:89` | checked positive above (CWE-190) |
| `internal/crypto/tenant_sign_approval.go:129` | bounded above (CWE-190) |
| `internal/crypto/tenantwrap/tenantwrap.go:238` | fixed-format buffer: a wrapped domain KEK has a fixed sealed length; an impossible oversize panics the slice bounds rather than truncating (CWE-190) |
| `internal/crypto/tls_channel_binding.go:43` | a fixed label plus a digest of at most 64 bytes (CWE-190) |
| `internal/crypto/weakkey/ec.go:182` | a baby step is at most 2^16, so it fits a uint32 (CWE-190) |
| `internal/crypto/weakkey/weakkey.go:403` | the sieve index is below 2^16, so it fits a uint64 (CWE-190) |
| `internal/decommission/gate/tenant_frame_test.go:42` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/decommission/reprotect/c0543_credential_plan_ref_test.go:112` | port was checked against the uint16 maximum above (CWE-190) |
| `internal/decommission/reprotect/host_custody_test.go:40` | port was checked against the uint16 maximum above (CWE-190) |
| `internal/decommission/store/projection.go:202` | rejected values above MaxInt64 immediately above. |
| `internal/decommission/store/projection.go:288` | rejected above MaxInt64 immediately above (CWE-190) |
| `internal/discovery/adcs/acl.go:114` | the offset is uint32-derived and bounded against len(raw) above (CWE-190). |
| `internal/discovery/adcs/adcs.go:438` | the attribute is a signed interval in two's complement (CWE-190) |
| `internal/discovery/adcs/adcs_test.go:205` | the fixed malformed fixture is below MaxUint16 (CWE-190). |
| `internal/discovery/adcs/adcs_test.go:232` | test SID inputs have at most 255 sub-authorities (CWE-190). |
| `internal/discovery/adcs/adcs_test.go:234` | ParseUint limits authority to 48 bits and this loop emits one byte at a time (CWE-190). |
| `internal/discovery/adcs/adcs_test.go:247` | deterministic test SIDs keep the ACE below MaxUint16 (CWE-190). |
| `internal/discovery/adcs/adcs_test.go:256` | deterministic test SIDs keep the object ACE below MaxUint16 (CWE-190). |
| `internal/discovery/adcs/adcs_test.go:276` | test call sites pass a bounded literal ACE set (CWE-190). |
| `internal/discovery/adcs/membership.go:287` | the signed LDAP groupType bitfield is range-checked as signed/unsigned 32-bit above (CWE-190). |
| `internal/discovery/adcs/membership.go:357` | the checked 3..18 field count makes this 0..15 (CWE-190). |
| `internal/discovery/adcs/membership.go:368` | ParseUint's 32-bit bound proves the conversion (CWE-190). |
| `internal/discovery/ctmonitor/httpfetcher.go:91` | end-start is at most the monitor's MaxBatch |
| `internal/dns/rfc2136/rfc2136.go:320` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:337` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:367` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:382` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:383` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:397` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:422` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dns/rfc2136/rfc2136.go:426` | DNS wire encoding of protocol-bounded fields (labels <=63, RDATA <=uint16) (CWE-190) |
| `internal/dynsecret/active_directory_reset_native_lab_test.go:305` | preparation is checked at <=64KiB before conversion (CWE-190) |
| `internal/dynsecret/active_directory_reset_native_lab_test.go:306` | predecessor is checked at <=1024 bytes before conversion (CWE-190) |
| `internal/dynsecret/active_directory_signin.go:200` | unix is within year 1970..9999, so the FILETIME fits (CWE-190) |
| `internal/dynsecret/cr596_password_logging_test.go:127` | port is returned by a TCP listener and bounded to 16 bits (CWE-190) |
| `internal/dynsecret/drivers.go:397` | SQL Server TDS prelogin framing of short bounded fields (CWE-190) |
| `internal/dynsecret/drivers.go:405` | SQL Server TDS prelogin framing of short bounded fields (CWE-190) |
| `internal/dynsecret/providers_real.go:2074` | a string length is never negative (CWE-190) |
| `internal/dynsecret/providers_real_test.go:742` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/dynsecret/totp.go:127` | step = now / period with now checked non-negative above (CWE-190) |
| `internal/dynsecret/totp.go:161` | s is checked non-negative above (CWE-190) |
| `internal/dynsecret/totp_verify_test.go:37` | a positive clock step in a test (CWE-190) |
| `internal/estate/events.go:251` | bounded by MaxInt64 above. |
| `internal/events/backup_history_test.go:439` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/events/backup_restore_floor_test.go:606` | tiny fixed test sequence |
| `internal/events/event_id_index_test.go:153` | the fixture index is bounded to one or two. |
| `internal/events/storage_use.go:65` | positive, checked above (CWE-190) |
| `internal/historycontinuity/continuity_test.go:203` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/idemgc/idemgc_test.go:35` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/kms/tpm/tpm_test.go:60` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/kms/tpm/tpm_test.go:94` | deliberate byte packing of a bounded TPM handle in a test helper (CWE-190) |
| `internal/kms/tpm/tpm_test.go:95` | deliberate byte packing of a bounded TPM handle in a test helper (CWE-190) |
| `internal/kms/tpm/tpm_test.go:96` | deliberate byte packing of a bounded TPM handle in a test helper (CWE-190) |
| `internal/kms/tpm/tpm_test.go:245` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/kms/tpm/tss2.go:100` | bounded below 64 KiB by the caller (CWE-190) |
| `internal/leader/leader_test.go:39` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/mdm/challenge/challenge.go:79` | unix-epoch seconds round-trip; in int64 range until year 292e9 (CWE-190) |
| `internal/mdm/challenge/challenge.go:90` | unix-epoch seconds round-trip; in int64 range until year 292e9 (CWE-190) |
| `internal/mdm/challenge/dynamic.go:80` | unix-epoch seconds; in int64 range until year 292e9 (CWE-190) |
| `internal/mdm/challenge/dynamic.go:119` | unix-epoch seconds round-trip (CWE-190) |
| `internal/netconfine/netconfine_linux.go:225` | an errno is a small positive number (CWE-190) |
| `internal/netconfine/netconfine_linux.go:252` | the filter is 14 instructions (CWE-190) |
| `internal/netsec/relay_egress.go:157` | LookupPort returned 0-65535, checked above (CWE-190) |
| `internal/objectstore/s3.go:433` | page is at most listPageSize (CWE-190) |
| `internal/objectstore/s3.go:515` | limit is at most listPageSize (CWE-190) |
| `internal/observ/trace.go:228` | deliberate byte packing of a trace id (CWE-190) |
| `internal/orchestrator/crash_durability_test.go:34` | a TCP port fits (CWE-190) |
| `internal/orchestrator/discovery.go:456` | retained sequence was checked against MaxInt64 before conversion. |
| `internal/orchestrator/main_test.go:77` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/orchestrator/operation_approvals.go:585` | a tombstone version is positive (CHECK version > 0) (CWE-190). |
| `internal/orchestrator/operation_approvals.go:595` | a negative stored version is classified as drift before conversion (CWE-190). |
| `internal/orchestrator/outbox_handle.go:19` | the top bit is cleared first, so the value fits int64 (CWE-190) |
| `internal/orchestrator/rewrap_tenant_command_owner_test.go:45` | net.TCPAddr.Port is bounded to the 16-bit TCP port range |
| `internal/orchestrator/secret_rotation.go:707` | the positive int64 value always fits exactly in uint64 (CWE-190). |
| `internal/orchestrator/secret_rotation_schedule_ref_identity_test.go:242` | test values below 2^53 (CWE-190) |
| `internal/orchestrator/tenant_registration_test.go:243` | bounded test sequence. |
| `internal/orchestrator/tenant_registration_test.go:324` | test event sequence is PostgreSQL bigint-bounded. |
| `internal/orchestrator/uncertain_delivery_release_test.go:143` | test values are small positive row numbers chosen by the test (CWE-190) |
| `internal/outboxgc/outboxgc_test.go:37` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/perf/live.go:1091` | page size is positive and small (CWE-190) |
| `internal/pqcmigration/cutover.go:201` | bounded above (CWE-190) |
| `internal/projections/application_secret_rebuild_test.go:150` | the binding validator proved this fixture version is positive (CWE-190). |
| `internal/projections/application_secret_rebuild_test.go:176` | the binding validator proved this fixture version is positive (CWE-190). |
| `internal/projections/aud64_test.go:43` | every generated fixture sequence is a positive small integer (CWE-190). |
| `internal/projections/c0543_sequence_refs_internal_test.go:78` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/projections/c0543_unknown_family_schema_internal_test.go:99` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/projections/catch_up_memory_test.go:95` | a small number of this test (CWE-190) |
| `internal/projections/certificate_sct.go:82` | latest is positive above (CWE-190) |
| `internal/projections/certificate_sct.go:105` | a log timestamp in milliseconds fits int64 (CWE-190) |
| `internal/projections/discovery_declaration_convergence_test.go:432` | migration 0199 constrains the sequence to non-negative bigint values |
| `internal/projections/event_seq_refs.go:130` | seq is at most MaxInt64 (CWE-190) |
| `internal/projections/event_seq_refs.go:161` | value is at most MaxInt64 (CWE-190) |
| `internal/projections/event_seq_refs.go:169` | DecodeRef returns a positive value (CWE-190) |
| `internal/projections/full_dr_test.go:700` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/projections/projections.go:9293` | checked against MaxInt64 above. |
| `internal/projections/projections.go:9310` | sequence was checked against MaxInt64 before conversion. |
| `internal/projections/projections.go:9323` | checked against MaxInt64 above. |
| `internal/projections/projections.go:9364` | event log sequences are stored as PostgreSQL bigint throughout the projection spine (CWE-190) |
| `internal/projections/projections_test.go:46` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/projections/secret_integrations.go:270` | the explicit bound above proves this event sequence fits PostgreSQL bigint. |
| `internal/projections/secret_integrations.go:277` | the explicit bound above proves this event sequence fits PostgreSQL bigint. |
| `internal/projections/secret_integrations_test.go:776` | embedded JetStream fixture sequences are bounded far below MaxInt64 (CWE-190). |
| `internal/projections/secret_integrations_test.go:929` | fixture sequence is tiny and asserted positive above. |
| `internal/projections/secret_sync_lifecycle.go:356` | observe checked the explicit PostgreSQL bigint bound. |
| `internal/projections/secret_sync_lifecycle_test.go:26` | fixture sequences are single-digit seconds (CWE-190). |
| `internal/projections/tenant_key_domain_test.go:59` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/projections/tenant_key_domain_test.go:341` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/protocols/acme/dnspersist.go:75` | bounded to 255 above (CWE-190) |
| `internal/protocols/acme/property_test.go:103` | test generator bounds the value to 0..4 (CWE-190) |
| `internal/protocols/acme/property_test.go:160` | generator output is bounded to ASCII a-z (CWE-190) |
| `internal/protocols/acme/property_test.go:170` | generator bounds the value to one byte (CWE-190) |
| `internal/protocols/ari/ari.go:94` | deterministic per-certificate renewal jitter (int64 seed reinterpreted for the PCG); scheduling spread, not a security decision (CWE-338, CWE-190) |
| `internal/protocols/est/property_test.go:142` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/protocols/est/property_test.go:155` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/protocols/ssh/krl_binary_test.go:29` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/protocols/ssh/ssh.go:759` | SSH wire string length, far under the uint32 bound for certificate fields (CWE-190) |
| `internal/reconcile/api/c0543_watermark_test.go:59` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/reconcile/stepcasource_test.go:50` | a TCP port from the kernel (CWE-190) |
| `internal/rotationcommand/identity.go:67` | bounded by MaxInt64 above (CWE-190) |
| `internal/rotationcommand/identity_test.go:100` | small positive test values (CWE-190) |
| `internal/scancollect/cilogs.go:245` | bounded by maxLogArchiveExpanded above |
| `internal/secretmigrate/assess.go:361` | bounded by MaxValueBytes (CWE-190) |
| `internal/server/agentchannel_served_test.go:949` | fixture sequences are single-digit seconds (CWE-190). |
| `internal/server/aud65_test.go:37` | fixture sequences are single-digit seconds (CWE-190). |
| `internal/server/audit_archive_download_served_test.go:70` | a test fixture count (CWE-190) |
| `internal/server/backup.go:350` | record counts bounded by the event log (CWE-190) |
| `internal/server/backup.go:567` | record counts bounded by the event log (CWE-190) |
| `internal/server/bundled_pg.go:156` | cfg.Port is checked above and the zero default is 5432 (CWE-190) |
| `internal/server/c0543_slice_views_test.go:71` | test values are small positive sequence numbers chosen by the test (CWE-190) |
| `internal/server/crypto_risk_report_served_test.go:58` | fixture sequences are single-digit seconds (CWE-190). |
| `internal/server/ct_inclusion.go:166` | a log timestamp after 1970 (CWE-190) |
| `internal/server/ct_inclusion.go:172` | a log timestamp in milliseconds fits int64 (CWE-190) |
| `internal/server/ct_inclusion.go:179` | a log's tree fits int64 (CWE-190) |
| `internal/server/ct_submission.go:517` | positive checked above (CWE-190) |
| `internal/server/decoy_failed_login_served_test.go:42` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/server/managedkeys_pkcs11_served_test.go:90` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/server/ordered_rollout_consent_served_test.go:137` | a user id is not negative |
| `internal/server/ordered_rollout_pipeline_served_test.go:73` | a user id is not negative |
| `internal/server/ordered_rollout_queue_served_test.go:199` | a user id is not negative |
| `internal/server/pam_breakglass_served_test.go:180` | a positive clock step in a test (CWE-190) |
| `internal/server/pam_browser.go:405` | offsets within the ring, at most 1 MiB apart (CWE-190) |
| `internal/server/pam_browser_console.go:461` | an opcode's two's-complement bits (CWE-190) |
| `internal/server/pam_browser_console.go:468` | a request id's two's-complement bits (CWE-190) |
| `internal/server/pam_browser_kube.go:225` | a 7-bit length below 126 (CWE-190) |
| `internal/server/pam_browser_kube.go:228` | a 16-bit length under 1<<16 (CWE-190) |
| `internal/server/pam_browser_kube.go:231` | a payload length, never negative (CWE-190) |
| `internal/server/pam_browser_kube_test.go:42` | test frame length below 126 (CWE-190) |
| `internal/server/pam_browser_kube_test.go:45` | test frame length under 1<<16 (CWE-190) |
| `internal/server/pam_browser_kube_test.go:48` | test frame length, never negative (CWE-190) |
| `internal/server/pam_gateway_mongo_served_test.go:167` | a request id's two's-complement bits (CWE-190) |
| `internal/server/pam_gateway_private_ca_served_test.go:71` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/server/pam_health.go:100` | a positive interval in nanoseconds, never negative (CWE-190) |
| `internal/server/pam_served_test.go:755` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/server/protocol_mounts.go:1165` | DER lengths of certificates/keys are orders of magnitude under the uint32 bound (CWE-190) |
| `internal/server/protocol_mounts.go:1167` | DER lengths of certificates/keys are orders of magnitude under the uint32 bound (CWE-190) |
| `internal/server/protocol_ra.go:631` | certificate, key and handle lengths are far below the uint32 bound (CWE-190) |
| `internal/server/recovery_projection_factory_test.go:178` | event test sequence is PostgreSQL bigint-bounded. |
| `internal/server/restore_outbox_pairs.go:105` | positive int64 is representable. |
| `internal/server/restore_outbox_pairs.go:109` | positive int64 is representable. |
| `internal/server/revocation.go:638` | value reduced modulo the shard count before conversion (CWE-190) |
| `internal/server/run.go:481` | bounded small ints from config (CWE-190) |
| `internal/server/secret_integrations_outbox.go:1512` | positive int64 is exactly representable as uint64. |
| `internal/server/secret_integrations_outbox.go:1516` | positive int64 is exactly representable as uint64. |
| `internal/server/secret_sync_source_sequence_test.go:69` | this fixture appends exactly two events. |
| `internal/server/secret_sync_source_sequence_test.go:80` | this fixture appends exactly two events. |
| `internal/server/secret_sync_source_sequence_test.go:85` | this fixture appends exactly two events. |
| `internal/server/secrets_rotation_served_test.go:2620` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/server/test_postgres_test.go:114` | test port is bounded by TCP listener |
| `internal/server/totp_seed_replace_served_test.go:76` | a positive clock step in a test (CWE-190) |
| `internal/server/tpm_challenge.go:115` | a current Unix time is positive (CWE-190) |
| `internal/server/tpm_challenge.go:147` | the value was written by issueTPMChallenge and is authenticated above (CWE-190) |
| `internal/signing/keystore.go:146` | enum values and set sizes documented bounded <256 in the framing header (CWE-190) |
| `internal/signing/keystore.go:148` | enum values and set sizes documented bounded <256 in the framing header (CWE-190) |
| `internal/signing/keystore.go:150` | enum values and set sizes documented bounded <256 in the framing header (CWE-190) |
| `internal/signing/keystore.go:152` | enum values and set sizes documented bounded <256 in the framing header (CWE-190) |
| `internal/signing/keystore.go:171` | enum values and set sizes documented bounded <256 in the framing header (CWE-190) |
| `internal/signing/keystore.go:180` | length bounded to 16 bits above (CWE-190) |
| `internal/signing/managedkeys_c0218_test.go:27` | a file descriptor is a small non-negative number |
| `internal/signing/managedkeys_c0218_test.go:34` | a file descriptor is a small non-negative number |
| `internal/signing/managedkeys_lock_unix.go:46` | file descriptors are small non-negative ints |
| `internal/signing/managedkeys_lock_unix.go:56` | file descriptors are small non-negative ints |
| `internal/slackapp/socket.go:207` | bounded by maxSocketMessage above (CWE-190) |
| `internal/slackapp/socket.go:231` | n <= 0xFFFF here (CWE-190) |
| `internal/slackapp/socket.go:234` | a length is non-negative (CWE-190) |
| `internal/store/access_bundle_standing_approvals.go:150` | positive by constraint (CWE-190) |
| `internal/store/access_bundles.go:142` | bounded above (CWE-190) |
| `internal/store/acme_dns01.go:314` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/acme_dns01.go:359` | non-negative by construction (CWE-190) |
| `internal/store/acme_upstream_ari.go:318` | JetStream sequence is bounded by PostgreSQL bigint (CWE-190) |
| `internal/store/acme_upstream_ari.go:378` | JetStream sequence is bounded by PostgreSQL bigint (CWE-190) |
| `internal/store/acme_upstream_ari.go:405` | DB CHECK keeps event_sequence positive (CWE-190) |
| `internal/store/adcs_decisions.go:46` | bounded above (CWE-190) |
| `internal/store/adcs_pending_requests.go:54` | bounded above (CWE-190) |
| `internal/store/application_secret_approval_test.go:50` | the binding validator proved this fixture version is positive (CWE-190). |
| `internal/store/archive_legal_hold.go:90` | event sequences fit int64 (CWE-190) |
| `internal/store/archive_legal_hold.go:124` | event sequences fit int64 (CWE-190) |
| `internal/store/archive_legal_hold.go:145` | event sequences fit int64 (CWE-190) |
| `internal/store/archive_legal_hold.go:149` | event sequences fit int64 (CWE-190) |
| `internal/store/archive_legal_hold.go:153` | event sequences fit int64 (CWE-190) |
| `internal/store/archive_legal_hold.go:197` | positive by constraint (CWE-190) |
| `internal/store/assurance_evidence.go:250` | non-negative by construction (CWE-190) |
| `internal/store/audit_anchor.go:47` | tenant-local audit ordinal fits a Postgres bigint (CWE-190) |
| `internal/store/audit_anchor.go:49` | event-log sequence fits a Postgres bigint (CWE-190) |
| `internal/store/audit_anchor.go:96` | the table CHECKs keep both positive (CWE-190) |
| `internal/store/audit_checkpoint.go:52` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/audit_checkpoint.go:86` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/audit_checkpoint.go:116` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/audit_feed.go:529` | PostgreSQL bigint event sequence is non-negative by schema (CWE-190) |
| `internal/store/audit_feed.go:530` | PostgreSQL bigint tenant sequence is non-negative by schema (CWE-190) |
| `internal/store/audit_feed.go:531` | PostgreSQL bigint tenant sequence is non-negative by schema (CWE-190) |
| `internal/store/audit_feed.go:532` | PostgreSQL bigint tenant sequence is non-negative by schema (CWE-190) |
| `internal/store/audit_feed.go:545` | positive PostgreSQL bigint by schema (CWE-190) |
| `internal/store/audit_feed.go:546` | positive PostgreSQL bigint by schema (CWE-190) |
| `internal/store/audit_retention_scope.go:22` | PostgreSQL advisory keys are signed bit patterns. |
| `internal/store/aws_honey_trail.go:76` | bounded above (CWE-190) |
| `internal/store/breakglass_authority_receipt.go:36` | MaxInt64 checked above. |
| `internal/store/breakglass_authority_receipt.go:85` | MaxInt64 checked above. |
| `internal/store/breakglass_authority_receipt.go:128` | MaxInt64 checked above. |
| `internal/store/breakglass_issue_receipt.go:35` | the explicit MaxInt64 bound above prevents narrowing (CWE-190). |
| `internal/store/breakglass_issue_receipt.go:93` | MaxInt64 bound above rejects narrowing (CWE-190). |
| `internal/store/breakglass_issue_receipt.go:136` | MaxInt64 bound above rejects narrowing (CWE-190). |
| `internal/store/breakglass_offline_receipts.go:38` | bounded above (CWE-190) |
| `internal/store/ca.go:653` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/ca.go:739` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/ca_rollover_draft.go:45` | event sequences fit int64 (CWE-190) |
| `internal/store/ca_rollover_draft.go:68` | positive by constraint (CWE-190) |
| `internal/store/ca_upstream_standing_approval.go:52` | event sequences fit int64 (CWE-190) |
| `internal/store/ca_upstream_standing_approval.go:64` | event sequences fit int64 (CWE-190) |
| `internal/store/ca_upstream_standing_approval.go:77` | event sequences fit int64 (CWE-190) |
| `internal/store/ca_upstream_standing_approval.go:94` | non-negative by constraint (CWE-190) |
| `internal/store/certificate_der_recovery.go:54` | event sequences fit int64 (CWE-190) |
| `internal/store/certificate_der_recovery.go:68` | positive by constraint (CWE-190) |
| `internal/store/certificate_receipt_lookup.go:82` | held to the column's range right here (CWE-190) |
| `internal/store/certificate_reprotection_recovery.go:32` | MaxInt64 bound above rejects narrowing (CWE-190). |
| `internal/store/certificate_sct.go:63` | positive by constraint (CWE-190) |
| `internal/store/certificate_sct.go:91` | event sequences fit int64 (CWE-190) |
| `internal/store/certificate_sct.go:104` | event sequences fit int64 (CWE-190) |
| `internal/store/code_signing_key_certificate.go:45` | bounded above (CWE-190) |
| `internal/store/code_signing_key_certificate.go:63` | bounded above (CWE-190) |
| `internal/store/code_signing_key_state.go:43` | bounded above (CWE-190) |
| `internal/store/code_signing_keys.go:45` | bounded above (CWE-190) |
| `internal/store/code_signing_transparency.go:51` | bounded above (CWE-190) |
| `internal/store/compliance_report_retention.go:62` | event sequences fit int64 (CWE-190) |
| `internal/store/compliance_report_retention.go:69` | event sequences fit int64 (CWE-190) |
| `internal/store/compliance_report_retention.go:93` | event sequences fit int64 (CWE-190) |
| `internal/store/compliance_report_retention.go:182` | event sequences fit int64 (CWE-190) |
| `internal/store/compliance_report_retention.go:202` | event sequences fit int64 (CWE-190) |
| `internal/store/compliance_report_retention.go:216` | non-negative by constraint (CWE-190) |
| `internal/store/compliance_report_run.go:294` | non-negative by constraint (CWE-190) |
| `internal/store/compliance_report_run.go:312` | event sequence is a positive PostgreSQL bigint. |
| `internal/store/compliance_report_run_lock.go:45` | advisory-lock keys intentionally use all 64 hash bits, including the sign bit. |
| `internal/store/compromise_incidents.go:63` | bounded above (CWE-190) |
| `internal/store/compromise_incidents.go:70` | bounded by the caller (CWE-190) |
| `internal/store/compromise_incidents.go:133` | bounded by the caller (CWE-190) |
| `internal/store/compromise_incidents.go:148` | bounded by the caller (CWE-190) |
| `internal/store/connector_lifecycle.go:476` | JetStream sequence fits PostgreSQL bigint by construction (CWE-190) |
| `internal/store/connector_lifecycle.go:532` | constrained positive PostgreSQL bigint (CWE-190) |
| `internal/store/connector_lifecycle.go:535` | constrained positive PostgreSQL bigint (CWE-190) |
| `internal/store/credential_usage.go:98` | bounded to int64 above (CWE-190) |
| `internal/store/cryptoasset_migration_test.go:73` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/store/deployment_kek_domain.go:156` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/deployment_kek_domain.go:191` | the column holds a non-negative event sequence (CWE-190) |
| `internal/store/discovery.go:217` | JetStream event sequences are stored in PostgreSQL bigint throughout the projection spine (CWE-190) |
| `internal/store/discovery.go:275` | the migration constrains this PostgreSQL bigint to non-negative values (CWE-190) |
| `internal/store/discovery_coverage.go:38` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/discovery_coverage.go:58` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/discovery_coverage.go:89` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/discovery_secret_move.go:110` | bounded to int64 above (CWE-190) |
| `internal/store/discovery_secret_move.go:125` | bounded to int64 above (CWE-190) |
| `internal/store/discovery_secret_move.go:157` | bounded to int64 above (CWE-190) |
| `internal/store/discovery_segments.go:74` | JetStream event sequences are stored in PostgreSQL bigint throughout the projection spine (CWE-190) |
| `internal/store/discovery_segments.go:107` | the migration constrains this PostgreSQL bigint to non-negative values (CWE-190) |
| `internal/store/discovery_segments.go:138` | the migration constrains this PostgreSQL bigint to non-negative values (CWE-190) |
| `internal/store/discovery_segments.go:199` | the migration constrains this PostgreSQL bigint to non-negative values (CWE-190) |
| `internal/store/dynamic_secret_lease_access.go:171` | bounded to int64 above (CWE-190) |
| `internal/store/endpoint_recovery_check.go:53` | event sequences fit int64 (CWE-190) |
| `internal/store/endpoint_recovery_check.go:85` | event sequences fit int64 (CWE-190) |
| `internal/store/endpoint_recovery_check.go:102` | positive by constraint (CWE-190) |
| `internal/store/endpoint_recovery_check.go:103` | positive by constraint (CWE-190) |
| `internal/store/endpoint_recovery_check.go:146` | a projected event sequence (CWE-190) |
| `internal/store/endpoint_verification.go:214` | event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/endpoint_verification.go:311` | non-negative by construction (CWE-190) |
| `internal/store/endpoint_verification.go:353` | constrained positive database sequence (CWE-190) |
| `internal/store/enrollment_diagnostics.go:95` | JetStream sequence fits positive bigint (CWE-190) |
| `internal/store/enrollment_diagnostics.go:234` | JetStream/PostgreSQL sequences share the signed-bigint storage bound (CWE-190) |
| `internal/store/enrollment_diagnostics.go:275` | JetStream/PostgreSQL sequences share the signed-bigint storage bound (CWE-190) |
| `internal/store/enrollment_diagnostics.go:385` | constrained positive bigint written from a JetStream sequence (CWE-190) |
| `internal/store/event_ingress_journal.go:168` | sequence was bounded to MaxInt64 before the transaction |
| `internal/store/external_ca_held.go:62` | bounded above (CWE-190) |
| `internal/store/external_observation.go:98` | event sequences fit int64 (CWE-190) |
| `internal/store/external_observation.go:116` | event sequences fit int64 (CWE-190) |
| `internal/store/external_observation.go:127` | non-negative by constraint (CWE-190) |
| `internal/store/external_observation.go:174` | non-negative by constraint (CWE-190) |
| `internal/store/factory_batches.go:66` | bounded above (CWE-190) |
| `internal/store/handed_over.go:67` | a stored event sequence is not negative |
| `internal/store/held_erasure.go:36` | range checked above (CWE-190) |
| `internal/store/held_erasure.go:87` | the column is checked positive (CWE-190) |
| `internal/store/host_file_changes.go:111` | JetStream sequence is bounded by PostgreSQL bigint (CWE-190) |
| `internal/store/host_file_changes.go:122` | JetStream sequence is bounded by PostgreSQL bigint (CWE-190) |
| `internal/store/incident_closures.go:39` | bounded above (CWE-190) |
| `internal/store/key_compromise_retry.go:25` | bounded above by the MaxInt64 check; the column is a Postgres bigint (CWE-190) |
| `internal/store/key_vault_disables.go:44` | bounded above (CWE-190) |
| `internal/store/kubernetes_cluster_controller.go:62` | an event sequence, bounded above (CWE-190) |
| `internal/store/kubernetes_cluster_controller.go:68` | an event sequence, bounded above (CWE-190) |
| `internal/store/kubernetes_cluster_controller.go:73` | an event sequence, bounded above (CWE-190) |
| `internal/store/kubernetes_cluster_controller.go:202` | stored from a non-negative event sequence (CWE-190) |
| `internal/store/kubernetes_posture.go:212` | stored from a non-negative event sequence (CWE-190) |
| `internal/store/kubernetes_posture.go:237` | an event sequence, bounded above (CWE-190) |
| `internal/store/kubernetes_posture.go:261` | an event sequence, bounded above (CWE-190) |
| `internal/store/leader.go:120` | each half of the key fits 32 bits (CWE-190) |
| `internal/store/listener_sessions.go:45` | bounded by MaxInt64 above. |
| `internal/store/mdm_check_ins.go:45` | bounded above (CWE-190) |
| `internal/store/migration_run.go:120` | JetStream/PostgreSQL event sequence is bounded by bigint (CWE-190) |
| `internal/store/migration_run.go:296` | positive bigint constrained by migration (CWE-190) |
| `internal/store/migration_run.go:320` | positive bigint constrained by migration (CWE-190) |
| `internal/store/migration_run.go:375` | positive bigint constrained by migration (CWE-190) |
| `internal/store/offboard.go:109` | a stored event sequence is never negative (CWE-190) |
| `internal/store/offboard_test.go:46` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `internal/store/operation_approvals.go:446` | the explicit MaxInt64 bound above prevents narrowing (CWE-190). |
| `internal/store/ordered_rollouts.go:89` | event sequence fits int64 (CWE-190) |
| `internal/store/ordered_rollouts.go:97` | event sequence fits int64 (CWE-190) |
| `internal/store/ordered_rollouts.go:105` | event sequence fits int64 (CWE-190) |
| `internal/store/ordered_rollouts.go:126` | event sequence fits int64 (CWE-190) |
| `internal/store/ordered_rollouts.go:149` | event sequence fits int64 (CWE-190) |
| `internal/store/ordered_rollouts.go:170` | event sequence fits int64 (CWE-190) |
| `internal/store/outbox_reconciliation_checkpoint.go:34` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/outbox_reconciliation_conflicts.go:76` | JetStream sequence fits PostgreSQL bigint by construction (CWE-190). |
| `internal/store/ownership_assignment.go:116` | event sequences fit PostgreSQL bigint |
| `internal/store/ownership_readiness.go:311` | event sequences fit PostgreSQL bigint |
| `internal/store/ownership_readiness.go:332` | event sequences fit PostgreSQL bigint |
| `internal/store/ownership_readiness.go:360` | persisted event sequences fit PostgreSQL bigint |
| `internal/store/ownership_readiness.go:431` | database constraint/event writer keeps sequence non-negative |
| `internal/store/ownership_roles.go:31` | event sequences fit PostgreSQL bigint |
| `internal/store/ownership_roles.go:47` | event sequences fit PostgreSQL bigint |
| `internal/store/pam.go:141` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/privacy_person_columns_test.go:174` | a loop index from 0 to 4 (CWE-190) |
| `internal/store/projection.go:858` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection.go:943` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection.go:1308` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection.go:1322` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection_applied_event_receipts.go:48` | both callers refuse a sequence above MaxInt64 (CWE-190) |
| `internal/store/projection_checkpoint.go:233` | event sequence fits the PostgreSQL bigint used by the event log (CWE-190) |
| `internal/store/projection_checkpoint.go:289` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:318` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:373` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:382` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:404` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:411` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:434` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:441` | log sequence fits PostgreSQL bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:455` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection_checkpoint.go:475` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/projection_tenant_quarantine.go:91` | checked positive above (CWE-190) |
| `internal/store/projection_tenant_quarantine.go:115` | the table accepts only positive sequences (CWE-190) |
| `internal/store/projection_tenant_quarantine.go:221` | range checked above (CWE-190) |
| `internal/store/provider_billing_sync.go:75` | bounded by the check above (CWE-190) |
| `internal/store/provider_doc_records.go:56` | bounded by the check above (CWE-190) |
| `internal/store/provider_permissions.go:283` | a log sequence fits a bigint (CWE-190) |
| `internal/store/provider_permissions.go:314` | a log sequence fits a bigint (CWE-190) |
| `internal/store/provider_permissions.go:325` | written from an unsigned sequence (CWE-190) |
| `internal/store/provider_psa_tickets.go:82` | bounded by the check above (CWE-190) |
| `internal/store/provider_rmm_devices.go:76` | bounded by the check above (CWE-190) |
| `internal/store/rehearsals.go:64` | bounded above (CWE-190) |
| `internal/store/removed_deciders.go:55` | event sequences fit int64 (CWE-190) |
| `internal/store/removed_deciders.go:80` | event sequences fit int64 (CWE-190) |
| `internal/store/restore_raw_history_journal.go:66` | checked against MaxInt64 above. |
| `internal/store/scanned_certificate_chain.go:23` | event sequences fit int64 (CWE-190) |
| `internal/store/secret_projects.go:88` | bounded to int64 above (CWE-190) |
| `internal/store/secret_rotation_schedule.go:139` | the query returns positive sequences only (CWE-190). |
| `internal/store/secret_rotation_schedule.go:148` | read from the same bigint column (CWE-190). |
| `internal/store/secret_rotation_schedule.go:338` | checked against MaxInt64 above (CWE-190). |
| `internal/store/secret_rotation_schedule.go:351` | checked against MaxInt64 above (CWE-190). |
| `internal/store/secret_rotation_schedule.go:378` | checked against MaxInt64 above (CWE-190). |
| `internal/store/secret_rotation_schedule.go:391` | checked against MaxInt64 above (CWE-190). |
| `internal/store/secret_rotation_schedule.go:487` | validateBoundSecretRotationScheduleRun rejects values above MaxInt64 (CWE-190). |
| `internal/store/secret_rotation_schedule.go:511` | validateBoundSecretRotationScheduleRun rejects values above MaxInt64 (CWE-190). |
| `internal/store/single_operator_secret_project_test.go:29` | one of two (CWE-190) |
| `internal/store/slack_app.go:52` | bounded above (CWE-190) |
| `internal/store/snapshot.go:1157` | the projection sequence is stored in a PostgreSQL bigint throughout this file (CWE-190) |
| `internal/store/snapshot.go:1177` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/spiffe_upstream_jwt_key.go:70` | event sequences fit int64 (CWE-190) |
| `internal/store/spiffe_upstream_jwt_key.go:86` | event sequences fit int64 (CWE-190) |
| `internal/store/spiffe_upstream_jwt_key.go:100` | event sequences fit int64 (CWE-190) |
| `internal/store/spiffe_upstream_jwt_key.go:114` | non-negative by constraint (CWE-190) |
| `internal/store/ssh_certificate_revocation.go:28` | bounded by MaxInt64 above. |
| `internal/store/sso_people.go:52` | an event sequence fits a bigint |
| `internal/store/switching_imports.go:124` | bounded above (CWE-190) |
| `internal/store/tenant.go:63` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/tenant.go:91` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/tenant_custom_role.go:42` | event sequences fit int64 (CWE-190) |
| `internal/store/tenant_custom_role.go:55` | event sequences fit int64 (CWE-190) |
| `internal/store/tenant_custom_role.go:67` | positive by constraint (CWE-190) |
| `internal/store/tenant_custom_role.go:158` | the column is a positive event sequence (CWE-190) |
| `internal/store/tenant_key_domain.go:171` | event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190) |
| `internal/store/tenant_key_recovery_domain.go:58` | LastTransitionSequence was bounded to MaxInt64 before the transaction |
| `internal/store/tenant_key_recovery_domain.go:74` | LastTransitionSequence was bounded to MaxInt64 before the transaction |
| `internal/store/tenant_key_recovery_domain.go:111` | sequence was bounded to MaxInt64 before the transaction |
| `internal/store/tenant_privacy_ref_key_test.go:52` | small loop index in a test fixture (CWE-190) |
| `internal/store/tsa_certificate.go:41` | event-log sequence fits a Postgres bigint (CWE-190) |
| `internal/store/tsa_certificate.go:76` | the table CHECK keeps it positive (CWE-190) |
| `internal/store/upsert_arbiter_race_test.go:94` | small fixture counters (CWE-190) |
| `internal/store/upsert_arbiter_race_test.go:105` | small fixture counter (CWE-190) |
| `internal/store/upsert_arbiter_race_test.go:220` | small fixture counter (CWE-190) |
| `internal/store/workload_attester_trust.go:504` | bounded above (CWE-190) |
| `internal/store/workload_attester_trust.go:517` | bounded above (CWE-190) |
| `internal/store/workload_attester_trust.go:529` | bounded above (CWE-190) |
| `internal/store/workload_attester_trust_commands.go:362` | bounded above (CWE-190) |
| `internal/store/workload_identity.go:166` | stream sequences stay far below MaxInt64 (CWE-190) |
| `internal/store/workload_jwt_keys.go:36` | bounded to int64 above (CWE-190) |
| `internal/succession/api/kem_data_key_pg_test.go:162` | a test value far below MaxInt64 (CWE-190) |
| `internal/succession/api/kem_data_key_pg_test.go:184` | a non-negative stream position (CWE-190) |
| `internal/succession/api/service.go:1583` | bounded to MaxInt64 by min above (CWE-190) |
| `internal/succession/background/workers_retirement_legacy_test.go:89` | TCP port was checked against [0, 65535] above. |
| `internal/succession/conformance/int20_fullstack_test.go:561` | source sequence was checked against MaxInt64 above (CWE-190). |
| `internal/succession/store/c0543_kem_request_projection_test.go:57` | a non-negative stream position (CWE-190) |
| `internal/succession/store/record_conflicts.go:41` | callers bound the epoch by math.MaxInt64 (CWE-190) |
| `internal/succession/store/record_conflicts.go:67` | the column only holds values written from a bounded uint64 (CWE-190) |
| `internal/succession/store/recovery_record_projection.go:260` | ev.Sequence is bounded by math.MaxInt64 above (CWE-190). |
| `internal/tenantseal/deployment_keyring.go:225` | a generation is a small positive counter checked by the table (CWE-190) |
| `internal/tenantseal/idempotency.go:96` | length framing of short bounded fields (CWE-190) |
| `internal/tenantview/eventref.go:42` | id is in (0, 2^52) (CWE-190) |
| `internal/tenantview/eventref.go:46` | p is below 2^52 (CWE-190) |
| `internal/tenantview/eventref.go:60` | v-RefBase is in [0, 2^52) (CWE-190) |
| `internal/tenantview/eventref.go:64` | n is below 2^52 (CWE-190) |
| `internal/tenantview/tenantview.go:113` | Mask returns at most 2^52, which fits int64 (CWE-190) |
| `internal/tenantview/tenantview.go:125` | n is below 2^52 (CWE-190) |
| `internal/tsa/fuzz_test.go:133` | crafted DER length byte for fuzz corpus; truncation is the crafted input (CWE-190) |
| `internal/tsa/fuzz_test.go:135` | crafted DER length byte for fuzz corpus (CWE-190) |
| `internal/tsa/fuzz_test.go:137` | crafted DER length bytes for fuzz corpus (CWE-190) |
| `internal/uncertain/uncertain.go:99` | bounded above (CWE-190) |
| `internal/uncertain/uncertain.go:114` | a row ID is positive (CWE-190) |
| `scripts/perf/cmd/soakcapture/main.go:280` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `scripts/perf/cmd/soakcapture/main.go:281` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `scripts/perf/cmd/soakcapture/main.go:452` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `scripts/perf/cmd/spineburst/main.go:703` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `scripts/perf/cmd/spineburst/main.go:704` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `scripts/perf/cmd/spineburst/main.go:728` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:500` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:1353` | bounded process identity comparison (CWE-190) |
| `tools/dodcensus/proof/launched.go:1385` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:1486` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:2008` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:2045` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:2245` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:2249` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/proof/launched.go:2899` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:195` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:201` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:207` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:214` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:229` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:241` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:250` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/runtime_runner_test.go:260` | bounded fixture/corpus value packing inside a test (CWE-190) |
| `tools/dodcensus/substrate_broker.go:427` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/substrate_broker.go:451` | bounded value packing in a developer tool, not a served binary (CWE-190) |
| `tools/dodcensus/substrate_broker.go:481` | bounded value packing in a developer tool, not a served binary (CWE-190) |

### G117 — CWE-200 Exposure of sensitive information (marshaled secret field) (77 sites)

| Location | Reason |
|---|---|
| `internal/agent/accessgateway/azure_test.go:25` | owned provider-envelope fixture; locked on parse and scratch wiped (CWE-200) |
| `internal/agent/accessgateway/console.go:85` | native federation Session grant; scratch wiped and request serialized from locked bytes (CWE-200) |
| `internal/agent/accessgateway/console_c0395_test.go:29` | owned STS-envelope fixture; parsed into locked bytes and scratch wiped (CWE-200) |
| `internal/agent/accessgateway/console_test.go:25` | owned STS-envelope fixture; parsed into locked bytes and scratch wiped (CWE-200) |
| `internal/agent/accessgateway/gcp_test.go:35` | owned provider-envelope fixture; private bytes are locked on parse and scratch is wiped (CWE-200) |
| `internal/agent/accessgateway/gcp_test.go:166` | owned provider-envelope fixture; private bytes are locked on parse and scratch is wiped (CWE-200) |
| `internal/auth/provider_hold.go:49` | the hold is marshaled only to be sealed; the caller wipes the bytes (CWE-499) |
| `internal/connector/kemp/kemp.go:385` | the device takes its key in the request, which goes only to it (CWE-499) |
| `internal/dynsecret/active_directory.go:124` | byte-backed rotated credential is sealed by the existing outbox rotation worker (CWE-200) |
| `internal/dynsecret/active_directory_prepared_json.go:107` | all three secret generations are cleared before marshaling public metadata (CWE-200) |
| `internal/dynsecret/active_directory_prepared_test.go:18` | synthetic byte-backed parser fixture, wiped and never logged (CWE-200) |
| `internal/dynsecret/active_directory_prepared_test.go:32` | synthetic rejected credential fixture, wiped and never logged (CWE-200) |
| `internal/dynsecret/active_directory_prepared_test.go:60` | synthetic byte-backed fuzz/parser seed, never logged (CWE-200) |
| `internal/dynsecret/active_directory_prepared_test.go:77` | synthetic byte-backed fuzz/parser seed, never logged (CWE-200) |
| `internal/dynsecret/active_directory_restore_test.go:41` | byte-backed synthetic credential DTO exercises rejected native recovery; never logged or persisted (CWE-200) |
| `internal/dynsecret/active_directory_signin_test.go:37` | a test's own fixture credential (CWE-200) |
| `internal/dynsecret/auth0.go:108` | the rotated client secret is this provider's output: the outbox seals it and only the secret's readers open it (CWE-200) |
| `internal/dynsecret/auth0.go:193` | client credentials go to the tenant's token endpoint over the guarded client and are not kept (CWE-200) |
| `internal/dynsecret/aws_cache_users.go:170` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/aws_cache_users.go:209` | the new user's password goes to the MemoryDB API over the guarded client and is not kept (CWE-200) |
| `internal/dynsecret/aws_honeytoken.go:168` | one-time decoy reveal; caller seals or writes and wipes this []byte (CWE-200) |
| `internal/dynsecret/aws_sts.go:269` | this is the reveal-once AWS STS credential payload; the caller seals it before storage (CWE-200) |
| `internal/dynsecret/cassandra.go:183` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/clickhouse.go:131` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/client_secrets.go:193` | the new secret is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/cloudflare.go:170` | the new token is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/convex.go:55` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/couchbase.go:145` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/datadog.go:183` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/dbt.go:60` | the new token is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/elasticsearch.go:187` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/esxi.go:110` | the rotated host credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/fireworks.go:117` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/github_app.go:228` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/hana.go:187` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/ibm_api_connect.go:155` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/ibm_api_connect.go:215` | the platform credentials go to the token endpoint over the guarded client and are not kept (CWE-200) |
| `internal/dynsecret/idp_admin.go:172` | the rotated administrator credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/kafka.go:340` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/ldap.go:359` | the reveal-once LDAP lease credential; the caller seals it before storage (CWE-200) |
| `internal/dynsecret/ldap.go:389` | the staged two-user credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/litellm.go:53` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/milvus.go:126` | the new user's password goes to the Milvus API over the guarded client and is not kept (CWE-200) |
| `internal/dynsecret/milvus.go:138` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/mongodb_atlas.go:155` | the new user's password goes to the Atlas Admin API over the guarded client and is not kept (CWE-200) |
| `internal/dynsecret/mongodb_atlas.go:184` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/mssql.go:281` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/mssql.go:385` | the staged credential is this provider's output: the outbox seals it and only an authorized read opens it (CWE-200) |
| `internal/dynsecret/network_api.go:137` | the rotated device credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/network_device.go:125` | the rotated device credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/oauth_client_credentials.go:311` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/openai.go:128` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/openrouter.go:78` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/oracle.go:240` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/providers_real.go:1878` | the dynamic-secret provider's minted credential payload; returning it is the API (CWE-200) |
| `internal/dynsecret/rabbitmq.go:150` | the new user's password goes to the management API over the guarded client and is not kept (CWE-200) |
| `internal/dynsecret/rabbitmq.go:177` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/redfish.go:104` | the rotated controller credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/snowflake.go:224` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/snowflake_keypair.go:121` | the rotated key pair is this provider's output: the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/supabase.go:61` | the new key is this provider's output: the outbox seals it and only its readers open it (CWE-200) |
| `internal/dynsecret/tailscale.go:156` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/dynsecret/unix_accounts.go:143` | the rotated local-account credential; the rotation seals it before storage (CWE-200) |
| `internal/dynsecret/vcenter_sso.go:133` | the rotated SSO credential; the rotation seals it before storage (CWE-200) |
| `internal/server/dynamic_secret_oracle_lab_test.go:276` | the lab's own initial password, seeded into the test tenant's secret store (CWE-200) |
| `internal/server/pam_breakglass.go:182` | the one-time break-glass release the responder asked for; returned as wiped bytes, never stored (CWE-200) |
| `internal/server/pam_desktop_served_test.go:192` | byte-backed fixture credential goes only to the encrypted secret store and private native pipe (CWE-200) |
| `internal/server/pam_directory_health_served_test.go:75` | a test's own fixture credential, to the encrypted secret store (CWE-200) |
| `internal/server/pam_gateway_aws_console_standin_test.go:123` | native federation protocol returns its owned issued sign-in token (CWE-200) |
| `internal/server/pam_gateway_azure_standin_test.go:110` | owned Graph addPassword protocol fixture; secret response bytes are wiped and held locked (CWE-200) |
| `internal/server/pam_gateway_azure_standin_test.go:182` | owned OAuth endpoint returns issued tokens; locked storage and wipeable JSON bytes (CWE-200) |
| `internal/server/pam_gateway_gcp_standin_test.go:186` | the owned OAuth endpoint must return its issued token; locked storage and wipeable JSON bytes (CWE-200) |
| `internal/server/secret_integrations_outbox.go:843` | the result is sealed by DoAtMostOnceEffect and plaintext is wiped after issue (CWE-200) |
| `internal/server/service_account_ad_rollback_served_test.go:182` | byte-backed owned bootstrap sent to the existing sealed-vault API; not logged (CWE-200) |
| `internal/server/service_account_ad_rollback_served_test.go:262` | synthetic byte-backed Unicode predecessor in the owned native fixture, never logged (CWE-200) |
| `internal/server/ssh_certificate_provider.go:111` | the lease credential is this provider's output: the outbox seals it and only the authorized issue response opens it (CWE-200) |
| `internal/server/token_exchange.go:108` | the token endpoint's response is the issued token, returned once to the caller that proved the subject token (CWE-200) |

### G118 — CWE-664 Improper lifetime control (goroutine context) (4 sites)

| Location | Reason |
|---|---|
| `internal/events/privacy_erasure_test.go:1592` | test goroutine lifecycle is managed by the test (CWE-664) |
| `internal/server/agenthttprenewal.go:72` | shutdown grace period must outlive the already-canceled parent context (CWE-664) |
| `internal/server/estmtls.go:221` | shutdown grace period must outlive the already-canceled parent context (CWE-664) |
| `internal/server/publication_http.go:67` | shutdown grace period must outlive the already-canceled parent context (CWE-664) |

### G120 — CWE-? (unmapped rule) (2 sites)

| Location | Reason |
|---|---|
| `internal/connector/a10/a10test/a10test.go:245` | limited in the line above (CWE-400) |
| `internal/connector/paloalto/paloaltotest/paloaltotest.go:608` | limited in the line above (CWE-400) |

### G122 — CWE-367 Time-of-check time-of-use race (walk callback) (34 sites)

| Location | Reason |
|---|---|
| `deploy/deploycheck_test.go:612` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `deploy/helm/airgap_bundle_test.go:278` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/ai_surface_placement_test.go:27` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/console_menu_names_test.go:64` | repository documentation (CWE-22) |
| `docs/deferred_wipe_guard_test.go:47` | walking the repo's own tree (CWE-22) |
| `docs/docs_test.go:2672` | test walks the repo's own checkout; no hostile symlink exposure (CWE-367) |
| `docs/embedded_postgres_teardown_test.go:46` | walks this repository's own test sources (CWE-22) |
| `docs/est_differential_test.go:190` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_completeness_test.go:293` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:966` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:1032` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:5248` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/provenance/authorship_test.go:103` | test walks the repo's own checkout; no hostile symlink exposure (CWE-22, CWE-367) |
| `docs/retired_names_test.go:50` | the walk stays inside the fixed source folders of this repository (CWE-22). |
| `internal/agent/discovery/mcpconfig.go:136` | the agent inventories operator-configured roots; reading discovered paths is the product function (CWE-22, CWE-367) |
| `internal/auditsink/discard_guard_test.go:44` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/config/known_env_names_test.go:47` | a file of this repository (CWE-22) |
| `internal/config/misspelled_env_test.go:54` | a file of this repository (CWE-22) |
| `internal/crypto/acmekey/production_guard_test.go:44` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/enterpriseoid/enterpriseoid_test.go:48` | walks this repository's own source |
| `internal/notify/response_buffer_guard_test.go:37` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/server/backup_stream_served_test.go:41` | the test's own backup set in its temporary folder (CWE-22) |
| `internal/server/backup_test.go:1083` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/server/erased_person_everywhere_served_test.go:148` | the test's own temporary files (CWE-22, CWE-367) |
| `internal/server/host_renewal_heal_served_test.go:394` | the test's own temporary files (CWE-22, CWE-367) |
| `internal/server/protect_correct102_guard_test.go:122` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/server/scan_annotation_served_test.go:81` | collected test fixture under t.TempDir (CWE-22) |
| `internal/server/secret_validity_providers_served_test.go:51` | test fixture under t.TempDir (CWE-22) |
| `internal/signing/design_test.go:142` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/signing/managedkeys_test.go:577` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/store/store_isolation_test.go:514` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/store/store_isolation_test.go:566` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/tenantnames/callers_test.go:45` | a source file of this repository (CWE-22) |
| `tools/paidcode/boundary/scan.go:82` | developer tool reading the repo paths it is pointed at (CWE-22) |

### G124 — CWE-1004 Sensitive cookie without protective attributes (61 sites)

| Location | Reason |
|---|---|
| `ee/enterpriseauth/scim_served_test.go:220` | explicit plaintext loopback fixture; the production TLS cookie remains Secure and __Host-prefixed (CWE-1004) |
| `ee/enterpriseauth/signin_saml_cookie_test.go:83` | request cookie for the local handler fixture (CWE-1004) |
| `ee/enterpriseauth/signin_saml_cookie_test.go:86` | request cookie for the local handler fixture (CWE-1004) |
| `ee/enterpriseauth/signin_saml_route_test.go:30` | test cookie against the test's own local server (CWE-1004) |
| `ee/enterpriseauth/signin_saml_route_test.go:31` | test cookie against the test's own local server (CWE-1004) |
| `ee/enterpriseauth/signin_saml_route_test.go:154` | test cookie against the test's own local server (CWE-1004) |
| `ee/enterpriseauth/signin_saml_route_test.go:155` | test cookie against the test's own local server (CWE-1004) |
| `ee/provider/idp_check.go:106` | HttpOnly, strict and sealed; Secure follows the served TLS mode. |
| `ee/provider/oidc_login.go:168` | credential cookie is HttpOnly, host-only, strict, and Secure follows the served TLS mode. |
| `ee/provider/oidc_login.go:190` | non-HttpOnly by design for double-submit CSRF; it is not a credential without the HttpOnly session. |
| `ee/provider/oidc_login.go:351` | deletion preserves the HttpOnly, strict, host-only session policy; Secure is false only in explicit loopback development mode (CWE-614). |
| `ee/provider/oidc_login.go:355` | this non-credential double-submit cookie must remain JavaScript-readable; strict and served-mode Secure still apply (CWE-614). |
| `ee/provider/oidc_login.go:372` | short-lived login state, HttpOnly; Lax so the IdP's top-level GET redirect returns it (CWE-614). |
| `ee/provider/oidc_login.go:379` | expiring login state (CWE-614). |
| `ee/provider/saml_authenticator.go:201` | credential cookie is HttpOnly, host-only, strict, and Secure follows the served TLS mode. |
| `ee/provider/saml_authenticator.go:210` | non-HttpOnly by design for double-submit CSRF; it is not a credential without the HttpOnly session. |
| `ee/provider/saml_authenticator.go:232` | deletion preserves the HttpOnly, strict, host-only session policy; Secure is false only in explicit loopback development mode (CWE-614). |
| `ee/provider/saml_authenticator.go:236` | this non-credential double-submit cookie must remain JavaScript-readable; strict and served-mode Secure still apply (CWE-614). |
| `ee/provider/saml_authenticator.go:351` | short-lived HttpOnly state/request correlation; None is paired with Secure for the required cross-site SAML POST. |
| `ee/provider/saml_authenticator.go:358` | expiry retains HttpOnly/Lax and uses insecure transport only in explicit loopback development mode (CWE-614). |
| `internal/agent/accessgateway/browser_tunnel.go:157` | CLI loopback uses plain HTTP, so Secure would prevent the required cookie (CWE-614) |
| `internal/agent/accessgateway/webconsole.go:1233` | the browser is on the CLI's plain-http loopback tunnel, so a Secure cookie would never come back; only template-named script cookies pass (CWE-614) |
| `internal/agent/accessgateway/webconsole_test.go:79` | test browser connects over plain HTTP loopback, where Secure would suppress the session cookie (CWE-614) |
| `internal/api/auth.go:1041` | short-lived HttpOnly correlation cookies; None is limited to Secure SAML POST state, not authenticated session cookies (CWE-1004) |
| `internal/api/auth.go:1052` | HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004) |
| `internal/api/auth.go:1076` | HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004) |
| `internal/api/auth.go:1083` | HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004) |
| `internal/api/auth_hardening_test.go:21` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:237` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:238` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:239` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:240` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:294` | explicit loopback-only plaintext development test (CWE-1004) |
| `internal/api/auth_test.go:324` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:325` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:326` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:327` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:474` | test cookie against the test's own local server (CWE-1004) (mismatch) |
| `internal/api/auth_test.go:496` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:517` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:564` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/auth_test.go:925` | test double-submit CSRF cookie must be JavaScript-readable, with Secure and SameSite set. |
| `internal/api/auth_test.go:968` | test double-submit CSRF cookie must be JavaScript-readable, with Secure and SameSite set. |
| `internal/api/csrf_test.go:37` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/csrf_test.go:52` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/csrf_test.go:53` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/csrf_test.go:70` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/csrf_test.go:71` | test cookie against the test's own local server (CWE-1004) |
| `internal/api/local_device.go:148` | HttpOnly, SameSite=Strict and (under TLS) Secure with the __Host- prefix are set; the cookie only selects which counter judges a passphrase (CWE-1004) |
| `internal/api/local_device_test.go:26` | a request cookie built by a test; attributes apply only to Set-Cookie responses (CWE-1004) |
| `internal/api/rate_limit_guard_test.go:50` | test cookie against the test's own local server (CWE-1004) |
| `internal/connector/netscaler/netscaler.go:429` | cookie on an outbound API request; response-cookie attributes do not apply (CWE-1004) |
| `internal/crypto/infratest/webconsole.go:284` | a double-submit CSRF token the page's scripts must read (CWE-1004) |
| `internal/projections/auth_resolver_test.go:170` | test cookie against the test's own local server (CWE-1004) |
| `internal/projections/auth_resolver_test.go:179` | test cookie against the test's own local server (CWE-1004) |
| `internal/server/c0065_login_source_served_test.go:125` | test client cookie for the test's own plain-HTTP loopback server (CWE-614) |
| `internal/server/local_signin_served_test.go:730` | test client cookie for the test's own plain-HTTP loopback server (CWE-614) |
| `internal/server/local_signin_served_test.go:731` | test client cookie, same server (CWE-614) |
| `internal/server/local_signin_served_test.go:793` | test client cookie for the test's own plain-HTTP loopback server (CWE-614) |
| `internal/server/other_organization_signin_served_test.go:45` | test client cookie for the test's own plain-HTTP loopback server (CWE-614) |
| `internal/server/other_organization_signin_served_test.go:46` | test client cookie, same server (CWE-614) |

### G201 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/store/migration_content_test.go:5330` | closed test table list above |

### G202 — CWE-? (unmapped rule) (2 sites)

| Location | Reason |
|---|---|
| `internal/dynsecret/discover_accounts.go:128` | fixed column names, no input (CWE-89) |
| `internal/store/migrate.go:712` | a quoted identifier from the migration file, never input (CWE-89) |

### G203 — CWE-? (unmapped rule) (3 sites)

| Location | Reason |
|---|---|
| `ee/whitelabel/email.go:109` | scheme and host validated above; https only (CWE-79) |
| `ee/whitelabel/email.go:126` | raster image data URI with a decodable base64 payload (CWE-79) |
| `internal/assurance/customer_render.go:200` | the logo matched logoDataURI: a base64 PNG, JPEG, GIF or WebP data URI, never script-capable SVG or another scheme (CWE-79). |

### G204 — CWE-78 OS command injection (561 sites)

| Location | Reason |
|---|---|
| `clients/embedded/est_client_test.go:55` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `clients/embedded/est_client_test.go:107` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `clients/signing/cmd/trstctl-ksp-register/signtool_windows_test.go:166` | the Windows SDK's signtool and certutil with test inputs |
| `clients/signing/ksp/module_test.go:132` | compiles the in-repo check program |
| `clients/signing/ksp/module_test.go:139` | runs the program just built |
| `clients/signing/pkcs11/module_test.go:88` | compiles the in-repo check program |
| `clients/signing/pkcs11/module_test.go:91` | runs the program just built |
| `clients/terraform/internal/terraformprovider/provider_tls_test.go:169` | fixed arguments to this test's own executable (CWE-78) |
| `cmd/trstctl-agent/edgeca_pkcs11_softhsm_container_test.go:36` | fixed docker invocation for the acceptance test (CWE-78) |
| `cmd/trstctl-agent/edgeca_pkcs11_softhsm_real_test.go:76` | fixed pkcs11-tool invocation inside the SoftHSM test container (CWE-78) |
| `cmd/trstctl-agent/ee_attach_hsm_test.go:36` | fixed local go tool listing this repository (CWE-78) |
| `cmd/trstctl-agent/module_cmd_test.go:133` | the compiler found on this machine (CWE-78) |
| `cmd/trstctl-agent/sshtrust.go:221` | operator-configured sshd reload command; running it is the feature (CWE-78) |
| `cmd/trstctl-agent/upgrade.go:209` | fixed service manager commands, or the administrator's --restart-command (CWE-78) |
| `cmd/trstctl-agent/upgrade.go:221` | the installed or signature-checked agent program (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows.go:61` | a copy of this program with fixed arguments (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:107` | the test runs this machine's tools and the programs it built (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:115` | the test runs this machine's tools and the programs it built (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:199` | fixed query of this machine's event log (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:263` | the program this test built (CWE-78) |
| `cmd/trstctl-signer/fips_startup_test.go:53` | current local test executable and bounded QA flags |
| `cmd/trstctl-signer/kms_gate_test.go:40` | fixed local go tool building this repository's signer (CWE-78) |
| `cmd/trstctl-signer/kms_gate_test.go:81` | the test's own freshly built signer binary (CWE-78) |
| `cmd/trstctl/backup_cmd_test.go:40` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `cmd/trstctl/demo.go:188` | sibling or locally installed agent, with fixed options (CWE-78) |
| `cmd/trstctl/stack.go:437` | the signer binary of this image, with paths from the stack's own settings |
| `deploy/deploycheck_test.go:121` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/deploycheck_test.go:445` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/deploycheck_test.go:455` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/alpine_packages_test.go:176` | fixed interpreter and the repository's own script (CWE-78) |
| `deploy/docker/context_canary_test.go:21` | fixed script and marker, test-owned path passed in its own argument (CWE-78). |
| `deploy/docker/context_size_test.go:20` | fixed repository script; the test-owned directory is a separate argv value, never shell code (CWE-78). |
| `deploy/docker/context_size_test.go:66` | fixed repository script; the test-owned directory is a separate argv value, never shell code (CWE-78). |
| `deploy/docker/dist_test.go:859` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/dist_test.go:989` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/dist_test.go:1321` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/dist_test.go:1387` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/edition_test.go:75` | repository Dockerfile, no external input |
| `deploy/docker/edition_test.go:103` | fixed build step with a test-only tag |
| `deploy/docker/reproducible_test.go:64` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/docker/reproducible_test.go:97` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/helm/agentchannel_test.go:429` | fixed test arguments (CWE-78) |
| `deploy/helm/airgap_bundle_test.go:34` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/helm/airgap_bundle_test.go:49` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/helm/airgap_bundle_test.go:111` | test executes a fixed local tool (CWE-78). |
| `deploy/helm/airgap_bundle_test.go:168` | fixed repository script under test. |
| `deploy/helm/airgap_bundle_test.go:232` | fixed stock checksum command over test-owned archive names. |
| `deploy/helm/airgap_image_binding_test.go:48` | fixed repository script under test with a test-chosen argument (CWE-78) |
| `deploy/helm/airgap_image_binding_test.go:131` | fixed repository script under test (CWE-78) |
| `deploy/helm/helm_docs_commands_test.go:48` | executes the repo's own documented helm command under test (CWE-78) |
| `deploy/helm/helm_docs_commands_test.go:109` | executes the repo's own documented helm command under test (CWE-78) |
| `deploy/helm/helm_test.go:1303` | fixed git tag query with a validated version (CWE-78) |
| `deploy/helm/maintenance_test.go:59` | fixed test arguments (CWE-78) |
| `deploy/helm/networkpolicy_coverage_test.go:89` | fixed test arguments (CWE-78) |
| `deploy/helm/preflight_test.go:17` | the chart test's own helm template invocation (CWE-78) |
| `deploy/helm/signer_hsm_test.go:58` | the chart test's own helm template invocation (CWE-78) |
| `deploy/helm/signer_serviceaccount_test.go:32` | the chart test's own helm template invocation (CWE-78) |
| `deploy/iac/iac_test.go:73` | fixed arguments to a test file in this repository (CWE-78) |
| `deploy/kubernetes/manifests_test.go:522` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/kubernetes/manifests_test.go:540` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `deploy/kubernetes/manifests_test.go:552` | test runs the repository's fixed renderer with a test image |
| `deploy/kubernetes/manifests_test.go:570` | test runs the repository's fixed renderer |
| `deploy/linux/allow_service_record_test.go:58` | runs this repository's own script |
| `deploy/local-oidc/oidc_test.go:112` | node path comes from LookPath and the script is a checked-in test target (CWE-78) |
| `deploy/local-oidc/oidc_test.go:300` | arguments are fixed checked-in scripts (CWE-78) |
| `deploy/local-oidc/oidc_test.go:532` | node path comes from LookPath and the script is a checked-in test target (CWE-78) |
| `deploy/n0076_signer_binding_test.go:96` | fixed test tooling with temp paths (CWE-78) |
| `deploy/n0076_signer_binding_test.go:116` | fixed tool, temp path (CWE-78) |
| `deploy/n0076_signer_binding_test.go:136` | fixed repo script and a temp artifact (CWE-78) |
| `deploy/n0076_signer_script_test.go:23` | fixed repo script and a temp artifact (CWE-78) |
| `docs/claim_applications_test.go:69` | test runs the repository's own committed generator against tempdir fixtures it just wrote itself (CWE-78) |
| `docs/containment_scripts_test.go:132` | the page's own scripts, written above into this test's directory (CWE-78) |
| `docs/cwe_register_test.go:18` | test runs the repo's own committed generator (CWE-78) |
| `docs/cwe_register_test.go:40` | test runs the repo's own committed generator against a tempdir fixture (CWE-78) |
| `docs/docs_drift_test.go:192` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `docs/fuzz_shim_guard_test.go:397` | fixed flags over discovered repository fuzz package directories (CWE-78) |
| `docs/lint_failure_test.go:59` | fixed timeout regression over an owned Python child (CWE-78) |
| `docs/lint_failure_test.go:232` | fixed local Make target in an owned test fixture (CWE-78) |
| `docs/lint_gate_test.go:25` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `docs/lint_gate_test.go:39` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `docs/lint_supervision_test.go:19` | fixed supervision regression with owned scanner and child fixtures (CWE-78) |
| `docs/signer_approval_token_example_test.go:63` | the test's own interpreter and temp script (CWE-78) |
| `docs/vuln_gate_test.go:64` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:27` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:37` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:38` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:40` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:41` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:49` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/protected_archive_minio_fixture_test.go:42` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `ee/auditcompliance/protected_archive_minio_fixture_test.go:47` | test removes the container it started (CWE-78) |
| `ee/auditcompliance/protected_archive_minio_fixture_test.go:48` | test inspects the container it started (CWE-78) |
| `ee/auditcompliance/report_object_lock_minio_served_test.go:45` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `ee/auditcompliance/report_object_lock_minio_served_test.go:50` | test removes the container it started (CWE-78) |
| `ee/auditcompliance/report_object_lock_minio_served_test.go:51` | test inspects the container it started (CWE-78) |
| `ee/auditcompliance/report_retention_versions_served_test.go:28` | fixed local Docker tool and approved fixture image (CWE-78) |
| `ee/enterpriseauth/auth_ldap_leaver_served_test.go:99` | fixed tool in the fixture this test started (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:144` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:149` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:155` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:172` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:183` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/auth_ldap_served_test.go:189` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/cr071_ldap_distrust_test.go:25` | this test reruns its own fixed binary with a fixed test selector, no shell or untrusted argument (CWE-78) |
| `ee/enterpriseauth/ldap_writeback_test.go:89` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/enterpriseauth/ntlm.go:116` | operator-pinned absolute helper path from deployment configuration, validated at startup (CWE-78) |
| `ee/kms/pkcs11/softhsm_container_test.go:187` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `ee/kms/wrapadapter/localstack_signer_test.go:170` | the repository's own signer (CWE-78) |
| `ee/kms/wrapadapter/localstack_signer_test.go:186` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/kms/wrapadapter/localstack_signer_test.go:187` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/kms/wrapadapter/localstack_signer_test.go:206` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/kms/wrapadapter/localstack_signer_test.go:224` | builds the repository's own command (CWE-78) |
| `ee/kms/wrapadapter/softhsm_signer_container_test.go:32` | fixed docker invocation for the acceptance test (CWE-78) |
| `ee/kms/wrapadapter/softhsm_signer_real_test.go:114` | fixed SoftHSM tool inside the test container (CWE-78) |
| `ee/managedkeys/signerwiring/softhsm_container_test.go:81` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `ee/provider/oidc_login_keycloak_test.go:36` | pinned image, local docker client (CWE-78) |
| `ee/provider/oidc_login_keycloak_test.go:81` | pinned image, fixed arguments (CWE-78) |
| `ee/provider/oidc_login_keycloak_test.go:85` | removes the container this test started (CWE-78) |
| `ee/provider/oidc_login_keycloak_test.go:86` | reads this test's container port (CWE-78) |
| `ee/provider/oidc_login_keycloak_test.go:103` | this test's container logs (CWE-78) |
| `internal/agent/decoy/watch_inode_linux_test.go:59` | the test's own link path (CWE-78) |
| `internal/agent/decoy/watch_linux_test.go:38` | the test's own decoy path (CWE-78) |
| `internal/agent/desktop/stock_served_test.go:85` | fixed viewer binary and loopback port allocated by this owned listener, no shell or credential arguments (CWE-78) |
| `internal/agent/desktop/stock_served_test.go:92` | test-built public keyboard/window arguments, fixed tool with no shell or upstream credential (CWE-78) |
| `internal/agent/discovery/pkcs11_softhsm_container_test.go:199` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/agent/discovery/pkcs11_softhsm_real_test.go:41` | fixed test-harness invocation of the OpenSC tool; the module path, token label and PIN come from the container harness environment, not from a request (CWE-78) |
| `internal/agent/relay/adcs_restrictions_windows.go:46` | CWE-78: the Windows SDK supplies System32, certutil.exe and command switches are fixed, and the bounded validated CA selector is one argv value; no shell or credentials are used. |
| `internal/agent/relay/adcsdatabase.go:426` | reviewed SEC-005 argv: fixed action flags built here; the binary is operator-configured and every value is validated as one non-option argument (CWE-78) |
| `internal/agent/relay/adcsdatabase.go:434` | reviewed SEC-005 argv: fixed flags built by this package; the binary is operator-configured and every value is validated as one non-option argument (CWE-78) |
| `internal/agent/relay/hostexec_haproxy_guard_test.go:153` | fixed Go builder and test-owned paths produce a self-contained fixture executable (CWE-78). |
| `internal/agent/relay/hostexec_iis_test.go:36` | fixed test fixture, temporary output directory |
| `internal/agent/relay/hostexec_iis_windows_test.go:54` | fixed Windows tools and test-owned identifiers |
| `internal/agent/relay/hostexec_iis_windows_test.go:189` | host-only test listener with a loopback address from net.Listen |
| `internal/agent/relay/hostrenew_tpm_test.go:192` | fixed Go tool compiles this test's owned source and output (CWE-78) |
| `internal/agent/relay/managed_files_test.go:71` | fixed test program and paths (CWE-78) |
| `internal/agent/relay/native_probe_host_test.go:35` | local stock test executable, fixed arguments. |
| `internal/agent/relay/native_probe_host_test.go:82` | fixed stock command against owned loopback fixtures. |
| `internal/agent/relay/starttls_stock_container_test.go:37` | fixed test operations (CWE-78) |
| `internal/agent/relay/starttls_stock_container_test.go:54` | fixed test build (CWE-78) |
| `internal/agent/relay/starttls_stock_container_test.go:85` | fixed lab setup (CWE-78) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:198` | fixed tool and arguments (CWE-78) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:289` | the stock init script with a fixed action (CWE-78) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:306` | the stock init script with a fixed action (CWE-78) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:118` | fixed tool and arguments (CWE-78) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:151` | fixed tool and arguments (CWE-78) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:468` | the lab's own postfix (CWE-78) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:470` | the lab's own dovecot (CWE-78) |
| `internal/agent/reportstate/local_account_rotation_test.go:303` | current Go test executable with one fixed test selector and an owned public temp root; no shell or credentials (CWE-78) |
| `internal/agent/reportstate/task_execution_test.go:337` | the current Go test executable and one fixed test name, public owned fixture root only, no shell or credential (CWE-78) |
| `internal/agent/secretrender/secretrender.go:818` | operator-configured reload argv from the renderer's own configuration; running it is the feature (CWE-78) |
| `internal/agent/sessionobserve/observer_linux_test.go:101` | the proof's own traffic script, named by the proof runner (CWE-78) |
| `internal/agent/sshkrl/revocations_test.go:92` | fixed ssh-keygen argv over test-owned temp paths |
| `internal/agent/sshtrust/sshd_live_test.go:61` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/agent/sshtrust/sshd_live_test.go:153` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/agent/sshtrust/sshd_live_test.go:179` | live-sshd test harness validating its own config with the resolved sshd binary (CWE-78) |
| `internal/agent/sshtrust/sshd_live_test.go:188` | HUPs the harness's own child sshd by pid (CWE-78) |
| `internal/agent/sshtrust/sshd_live_test.go:240` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/agent/workloadapi/attest_darwin_test.go:75` | test runs the system nc against its own socket (CWE-78) |
| `internal/agent/workloadapi/attest_linux_test.go:138` | the test re-executes its own binary (CWE-78) |
| `internal/agent/workloadapi/attest_linux_test.go:155` | the system sleep binary (CWE-78) |
| `internal/agentid/delegation/signer_subprocess_test.go:257` | fixed test-built signer executable and task-owned JSON path (CWE-78) |
| `internal/agentid/delegation/signer_subprocess_test.go:406` | executable and argv are fixed; output is confined to TempDir (CWE-78). |
| `internal/agentid/intwire/delegation_guide_test.go:49` | the repository's own guide |
| `internal/agentid/verify/wasm_parity_test.go:53` | executable and argv are fixed; output is confined to TempDir (CWE-78). |
| `internal/agentid/verify/wasm_parity_test.go:63` | execShim is Go's fixed wasm_exec_node shim and wasmOut is this test's TempDir artifact (CWE-78). |
| `internal/api/headerauth_guard_test.go:34` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/api/headerauth_guard_test.go:39` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/api/incident_ca_anchors_add_test.go:17` | the test's own harmless command (CWE-78) |
| `internal/ca/shellca/shellca.go:120` | the shell-CA backend exists to run the operator's configured signing command (CWE-78) |
| `internal/ca/smallstep/stock_test.go:42` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/ca/vaultpki/stock_test.go:29` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/cli/access_tunnel_cap_cr037_test.go:88` | fixed stock-client command and this test's private kubeconfig (CWE-78) |
| `internal/cli/cbom_scan.go:101` | the operator names the scanner and its arguments; running it is the command's purpose (CWE-78) |
| `internal/cli/cli_test.go:2696` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/cli/secret_scan_fixture_test.go:20` | test-owned fixture script queried only for its version without a shell (CWE-78) |
| `internal/cli/secret_scan_fixture_test.go:30` | test-owned fixture script and literal argument vectors, without a shell (CWE-78) |
| `internal/cli/secret_scan_fixture_test.go:37` | test-owned fixture script writes the report in this test's temporary directory (CWE-78) |
| `internal/cli/secret_scan_fixture_test.go:89` | test operator's configured scanner queried only for its version without a shell (CWE-78) |
| `internal/cli/ssh_krl_host_job_test.go:94` | the repository's own script, with settings in a test directory |
| `internal/cli/ssh_krl_host_job_test.go:194` | the repository's own script, with settings in a test directory |
| `internal/connector/localops.go:764` | operator-configured local-ops action command; running it is the feature (CWE-78) |
| `internal/connector/stock_proxy_test.go:53` | fixed test operations (CWE-78) |
| `internal/connector/stock_proxy_test.go:64` | fixed test operations (CWE-78) |
| `internal/connector/stock_proxy_test.go:146` | fixed test image (CWE-78) |
| `internal/connector/stock_proxy_test.go:167` | the container this test made (CWE-78) |
| `internal/connector/wasm/host/host_test.go:45` | fixed toolchain and package; output confined to the temp dir (CWE-78). |
| `internal/crypto/kmswrap/external_kms.go:230` | operator-configured external KMS helper command (CWE-78) |
| `internal/crypto/offline_intermediate_runbook_test.go:42` | openssl and the shell commands of the runbook, in the test's own folder (CWE-78) |
| `internal/crypto/pfx/alias_test.go:92` | runs the locally installed JDK tool with fixed arguments (CWE-78). |
| `internal/crypto/pfx/alias_test.go:136` | stock JDK import uses disposable test paths and a password file, never a shell or secret argv (CWE-78). |
| `internal/crypto/pfx/certonly_test.go:255` | the test runs the system openssl on its own files (CWE-78) |
| `internal/crypto/possession_openssl_test.go:25` | the test's own openssl binary and fixed arguments (CWE-78) |
| `internal/crypto/pqc_x509_test.go:61` | LookPath-resolved OpenSSL with fixed arguments |
| `internal/crypto/pqc_x509_test.go:70` | LookPath-resolved OpenSSL; arguments are test-owned paths and flags |
| `internal/crypto/protected_keyfile_test.go:46` | the test's own openssl binary and fixed arguments (CWE-78) |
| `internal/crypto/secret/protected_darwin_test.go:61` | execute this test binary with a fixed test selector and no shell |
| `internal/crypto/ssh_signin_report_windows_test.go:33` | the fixed report script this test proves, run on the test host (CWE-78) |
| `internal/crypto/tlsprobe/openssl.go:104` | trusted absolute local executable; fixed verb/options; no shell or remote command. |
| `internal/crypto/tlsprobe/starttls_test.go:126` | fixed arguments against a loopback test listener (CWE-78) |
| `internal/crypto/tlsprobe/tls13_test.go:469` | LookPath-resolved OpenSSL, fixed arguments |
| `internal/crypto/tlsprobe/tls13_test.go:474` | the installed OpenSSL with fixed arguments and files in the directory of the test (CWE-78) |
| `internal/crypto/tlsprobe/tls13_test.go:485` | the installed OpenSSL with fixed arguments and files in the directory of the test (CWE-78) |
| `internal/crypto/windependents/pool_runtime_windows.go:40` | fixed inbox IIS executable in native System32, read-only operation and validated pool name; no shell/credentials (CWE-78) |
| `internal/crypto/windependents/rotation_native_windows_test.go:279` | exact compiler-output digest verified by the parent; absolute regular lab binary, fixed argv, no shell or credential argument (CWE-78) |
| `internal/decommission/conformance/release_test.go:24` | goBin is derived from runtime.GOROOT and every argument is fixed (CWE-78). |
| `internal/decommission/conformance/release_test.go:419` | fixed argv, no user input (CWE-78) |
| `internal/dns/rfc2136/stock_test.go:32` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/dynsecret/active_directory_lab_test.go:153` | fixed stock tools and test-owned public directory arguments; password arrives on an inherited pipe, no shell (CWE-78) |
| `internal/dynsecret/active_directory_reset_native_lab_test.go:216` | this exact owned test executable and public fixture references; key material travels only through the anonymous stdin pipe (CWE-78) |
| `internal/dynsecret/active_directory_reset_native_lab_test.go:247` | fixed stock LDAP binary and exact owned DN; only a private inherited pipe carries the password, no argv/environment/plain file (CWE-78) |
| `internal/dynsecret/active_directory_signin_lab_test.go:64` | the lab runner's own container and stock Samba tools; no credential arguments (CWE-78) |
| `internal/dynsecret/active_directory_signin_lab_test.go:91` | the lab runner's own container, stock OpenLDAP tool, a deliberately wrong lab password (CWE-78) |
| `internal/kmip/independent_verifier_test.go:119` | python is LookPath-resolved and module is a fixed repository verifier path (CWE-78). |
| `internal/kmip/pykmip_client_test.go:63` | test-owned Docker image and fixed client arguments (CWE-78) |
| `internal/kms/tpm/swtpm_container_test.go:110` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/kms/tpm/swtpm_host_key_provider_test.go:92` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_host_key_provider_test.go:112` | fixed tool and arguments (CWE-78) |
| `internal/kms/tpm/swtpm_host_key_provider_test.go:177` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_host_key_provider_test.go:217` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_nginx_reexec_test.go:151` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_nginx_reexec_test.go:162` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_nginx_reexec_test.go:199` | fixed tool and test paths (CWE-78) |
| `internal/kms/tpm/swtpm_services_l2_test.go:39` | fixed tool and arguments (CWE-78) |
| `internal/kms/tpm/swtpm_services_l2_test.go:43` | fixed tool and arguments (CWE-78) |
| `internal/kms/tpm/swtpm_services_l2_test.go:57` | fixed tool and arguments (CWE-78) |
| `internal/kms/tpm/swtpm_services_l2_test.go:138` | fixed commands in the isolated Debian test image (CWE-78) |
| `internal/kms/tpm/swtpm_services_l2_test.go:308` | the lab's own PostgreSQL (CWE-78) |
| `internal/netconfine/netconfine_linux.go:62` | re-executes this exact binary with validated helper arguments inside the new namespaces (CWE-78). |
| `internal/netconfine/netconfine_linux.go:140` | runs the launcher's own command line verbatim, without a shell, inside the confined network (CWE-78) |
| `internal/netconfine/netconfine_linux_test.go:52` | the test runs only its own binary through Wrap |
| `internal/netconfine/netconfine_linux_test.go:191` | the test re-runs its own binary through Wrap |
| `internal/objectstore/minio_lock_test.go:43` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `internal/objectstore/minio_lock_test.go:48` | test removes the container it started (CWE-78) |
| `internal/objectstore/minio_lock_test.go:49` | test inspects the container it started (CWE-78) |
| `internal/objectstore/minio_lock_test.go:64` | test reads the container it started (CWE-78) |
| `internal/orchestrator/crash_durability_test.go:50` | the test's own PostgreSQL binary and directory (CWE-78) |
| `internal/perf/live.go:943` | perf harness building/running the repo's own signer with the go toolchain (CWE-78) |
| `internal/perf/live.go:1115` | perf harness building/running the repo's own signer with the go toolchain (CWE-78) |
| `internal/perf/resource_fds_test.go:95` | test executes its own binary as an owned child (CWE-78) |
| `internal/pluginhost/raw_api_boundary_test.go:44` | fixed go build command, literal tag table, owned temp output; no shell or user arguments (CWE-78). |
| `internal/pqc/native_probe_test.go:74` | pinned local stock executable and owned loopback fixture. |
| `internal/pqc/prepared_leaf_openssl_test.go:63` | LookPath-resolved OpenSSL, fixed verbs, loopback and TempDir artifacts. |
| `internal/pqc/prepared_leaf_openssl_test.go:83` | Fixed stock TLS validation command against the owned loopback server. |
| `internal/pqc/pure_x509_openssl_test.go:129` | path is exec.LookPath("openssl") and arguments are fixed (CWE-78). |
| `internal/pqc/pure_x509_openssl_test.go:139` | executable is the LookPath-resolved OpenSSL and test call sites supply fixed verbs plus TempDir paths (CWE-78). |
| `internal/pqc/signer_served_test.go:88` | executable and argv are fixed; output is confined to TempDir (CWE-78). |
| `internal/pqcruntime/spiffe_hybrid_test.go:81` | path is exec.LookPath("openssl") and arguments are fixed (CWE-78). |
| `internal/pqcruntime/spiffe_hybrid_test.go:91` | executable is the LookPath-resolved OpenSSL and call sites supply fixed verbs plus TempDir paths (CWE-78). |
| `internal/projections/server_assembly_test.go:44` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/acme/certbot_client_test.go:240` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/conformance_test.go:116` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/mldsa_csr_test.go:101` | fixed local tool (CWE-78) |
| `internal/protocols/cmp/mldsa_csr_test.go:123` | fixed local tool and tempdir paths (CWE-78) |
| `internal/protocols/cmp/mldsa_csr_test.go:131` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/openssl_client_test.go:48` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/openssl_client_test.go:114` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/openssl_client_test.go:227` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/cmp/openssl_client_test.go:259` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/est/differential_test.go:101` | test executes a fixed local tool or fixture it built itself (CWE-78) (-g: get cacerts) |
| `internal/protocols/est/differential_test.go:169` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/est/differential_test.go:196` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/scep/sscep_client_test.go:55` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/scep/sscep_client_test.go:74` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/protocols/ssh/krl_binary_test.go:217` | fixed reference tool and task-owned test files (CWE-78) |
| `internal/protocols/ssh/krl_binary_test.go:309` | fixed reference tool and task-owned test files (CWE-78) |
| `internal/protocols/ssh/krl_binary_test.go:313` | fixed reference tool and task-owned test files (CWE-78) |
| `internal/protocols/ssh/krl_signed_test.go:74` | fixed reference tool and task-owned test files (CWE-78) |
| `internal/protocols/ssh/krl_signed_test.go:166` | fixed reference daemon on a loopback test port |
| `internal/protocols/ssh/krl_signed_test.go:184` | fixed reference client on a loopback test port |
| `internal/protocols/ssh/ssh_test.go:146` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:264` | fixed docker subcommands with test-owned arguments (CWE-78) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:278` | fixed docker cleanup of test-owned resources (CWE-78) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:321` | fixed docker probe of the test's own container (CWE-78) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:432` | fixed docker probe of the test's own container (CWE-78) |
| `internal/reconcile/kmipsource_pykmip_test.go:43` | fixed docker subcommands with test-owned arguments (CWE-78) |
| `internal/reconcile/kmipsource_pykmip_test.go:97` | removes the test's own container (CWE-78) |
| `internal/reconcile/kmipsource_pykmip_test.go:102` | fixed seeding script inside the test's own container (CWE-78) |
| `internal/rpverify/verifier_test.go:373` | fixed argv, no user input (CWE-78) |
| `internal/secretscan/gitdiff.go:169` | fixed git/gitleaks binaries over the operator's own repository (CWE-78) |
| `internal/secretscan/gitdiff_test.go:93` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/secretscan/gitleaks.go:421` | fixed git/gitleaks binaries over the operator's own repository (CWE-78) |
| `internal/secretscan/gitleaks_rule_ids_native_test.go:18` | resolved pinned scanner and test-owned inputs (CWE-78) |
| `internal/secretscan/gitleaks_version.go:24` | resolved executable, fixed metadata query before scan input (CWE-78) |
| `internal/secretscan/installer_retry_test.go:96` | the test's own script, against its own server (CWE-78) |
| `internal/secretscan/installer_retry_test.go:192` | the shipped wrapper around the test's own stand-in (CWE-78) |
| `internal/secretscan/move.go:152` | the pinned gitleaks binary over the operator's own checkout (CWE-78) |
| `internal/secretscan/move_test.go:52` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/secretscan/repository.go:411` | fixed git/gitleaks binaries over the operator's own repository (CWE-78) |
| `internal/secretscan/repository_credential_test.go:45` | the local git (CWE-78) |
| `internal/secretscan/repository_credential_test.go:85` | the local git over the test's own repository (CWE-78) |
| `internal/secretscan/residue_test.go:85` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/secretscan/residue_test.go:89` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/secretscan/residue_test.go:102` | local Git over this test's own repository (CWE-78) |
| `internal/secretscan/trstctl_rules_test.go:99` | the resolved gitleaks binary, asked only its version (CWE-78) |
| `internal/secretscan/trstctl_rules_test.go:135` | the pinned gitleaks over this test's own temp corpus (CWE-78) |
| `internal/secretscli/secretscli.go:118` | runs the operator's own command line verbatim; injecting secrets into their process is the feature (CWE-78) |
| `internal/server/agent_workload_api_darwin_path_test.go:42` | test builds a fixed local fixture (CWE-78) |
| `internal/server/agent_workload_api_darwin_path_test.go:96` | test runs the client it built (CWE-78) |
| `internal/server/agent_workload_api_gospiffe_test.go:216` | test executes a fixed local fixture (CWE-78) |
| `internal/server/agent_workload_api_stock_clients_test.go:133` | the stock helper on PATH with a config this test wrote (CWE-78) |
| `internal/server/agent_workload_jwt_bundles_test.go:80` | test executes a fixed local fixture (CWE-78) |
| `internal/server/agid_auto_trust.go:115` | the sibling trstctl-signer binary with fixed flags and a control-plane-built public binding; no shell (CWE-78) |
| `internal/server/agid_auto_trust_binaries_test.go:71` | test launches the binary it just built (CWE-78) |
| `internal/server/agid_auto_trust_binaries_test.go:157` | fixed repository targets (CWE-78) |
| `internal/server/agid_auto_trust_binaries_test.go:178` | fixed curl arguments against the lab's own loopback server (CWE-78) |
| `internal/server/audit_export_formats_served_test.go:267` | fixed binary built by this test; arguments are fixed/test-owned paths and enum values (CWE-78) |
| `internal/server/audit_export_formats_served_test.go:292` | fixed repository binary and test-owned destination (CWE-78) |
| `internal/server/audit_feed_lab_p5_test.go:227` | the runner's own lab container (CWE-78) |
| `internal/server/audit_feed_lab_p5_test.go:234` | the runner's own lab container (CWE-78) |
| `internal/server/aws_honeytoken_trail_served_test.go:41` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/backup_test.go:1042` | fixed repository binary and test-owned destination (CWE-78) |
| `internal/server/bundled_pg_dependency_test.go:19` | fixed local Go tool and package pattern (CWE-78) |
| `internal/server/bundled_pg_stop_test.go:174` | a fixed program and a number (CWE-78) |
| `internal/server/ca_hierarchy_key_import_served_test.go:99` | fixed tool and package targets, output to this test's temporary directory (CWE-78) |
| `internal/server/ca_hierarchy_key_import_served_test.go:125` | this test executes a local signer it built in its private fixture (CWE-78) |
| `internal/server/ca_hierarchy_key_import_served_test.go:155` | this test executes a local signer it built in its private fixture (CWE-78) |
| `internal/server/ca_hierarchy_key_import_served_test.go:317` | the test compiles and executes the local CLI in an isolated fixture (CWE-78) |
| `internal/server/ca_hierarchy_pqc_served_test.go:33` | LookPath-resolved OpenSSL with fixed arguments |
| `internal/server/ca_hierarchy_pqc_served_test.go:42` | LookPath-resolved OpenSSL; arguments are test-owned paths and flags |
| `internal/server/cbom_native_served_test.go:171` | resolved stock OpenSSL, fixed arguments and owned loopback fixture paths (CWE-78). |
| `internal/server/cloud_workload_replacement_served_test.go:142` | validated 64-hex owned test container ID and constant stock-client program, separate argv, no shell (CWE-78) |
| `internal/server/codesign_cosign_lab_p9_test.go:67` | the lab runner names the network and the local cosign image (CWE-78) |
| `internal/server/codesign_cosign_rekor_lab_p9l2_test.go:101` | the lab runner names the network and the local cosign image (CWE-78) |
| `internal/server/codesign_ksp_served_p9_test.go:77` | test builds the in-repo provider (CWE-78) |
| `internal/server/codesign_ksp_served_p9_test.go:84` | test compiles the in-repo C caller (CWE-78) |
| `internal/server/codesign_ksp_served_p9_test.go:90` | test runs the caller it just built (CWE-78) |
| `internal/server/codesign_notation_lab_p9_test.go:73` | the lab runner names the verified Notation binary (CWE-78) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:83` | the lab runner names the local tool images (CWE-78) |
| `internal/server/codesign_stock_tools_served_test.go:245` | test builds the in-repo plugin (CWE-78) |
| `internal/server/codesign_stock_tools_served_test.go:262` | test runs the plugin it just built (CWE-78) |
| `internal/server/compose_e2e_tls_test.go:245` | exact shipped prefix plus fixed test invocation, only owned loopback listeners (CWE-78). |
| `internal/server/console_downloads_served_test.go:165` | node from PATH runs the repository's own console test (CWE-78). |
| `internal/server/cr039_redis_gateway_tls_served_test.go:21` | fixed pinned fixture image (CWE-78) |
| `internal/server/cr597_redis_native_test.go:25` | reads exact pinned fixture image only (CWE-78) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:44` | docker with the lab's own arguments and the runner's image (CWE-78) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:116` | the lab's own container name (CWE-78) |
| `internal/server/decoy_kubernetes_kind_lab_q6o2_test.go:142` | kind and kubectl with the lab's own arguments (CWE-78) |
| `internal/server/discovery_certcentral_served_test.go:28` | runs this test executable with fixed arguments and no shell (CWE-78) |
| `internal/server/discovery_sectigo_served_test.go:26` | test executable with a fixed selector isolates the fixture trust root (CWE-78) |
| `internal/server/docker_fixture_command_test.go:20` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/server/dod_signer_binary_test.go:85` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/dynamic_secret_access_databases_container_test.go:38` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/dynamic_secret_access_served_test.go:385` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/dynamic_secret_totp_lab_test.go:35` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/dynamic_secret_totp_lab_test.go:82` | fixed lab image, arguments built by the test (CWE-78) |
| `internal/server/embedded_client_served_test.go:39` | builds the repository's own client (CWE-78) |
| `internal/server/embedded_client_served_test.go:74` | runs the client the test built (CWE-78) |
| `internal/server/embedded_client_served_test.go:82` | opt-in container run of the same client (CWE-78) |
| `internal/server/enrollment_relay_served_test.go:107` | fixed current test binary and fixed test selector (CWE-78) |
| `internal/server/est_libest_served_tls_policy_test.go:71` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/est_mtls_reenroll_served_test.go:171` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/esxi_vcsim_served_test.go:70` | the stock simulator on PATH with fixed arguments (CWE-78) |
| `internal/server/first_run_binaries_test.go:68` | fixed curl arguments against the lab's own loopback server (CWE-78) |
| `internal/server/first_run_binaries_test.go:256` | fixed curl arguments against the lab's own loopback server (CWE-78) |
| `internal/server/github_action_served_test.go:281` | the test deliberately executes a generated copy of the fixed shipped action script (CWE-78). |
| `internal/server/java_sdk_served_test.go:56` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/java_sdk_served_test.go:60` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/java_sdk_served_test.go:91` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:53` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:98` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:103` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:109` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:113` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:116` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:122` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:170` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/lab_openldap_test.go:195` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/mcp_authorization_keycloak_test.go:125` | test executes the reference binary it built itself (CWE-78) |
| `internal/server/mcp_authorization_keycloak_test.go:357` | test builds the in-repo reference module (CWE-78) |
| `internal/server/mcp_authorization_keycloak_test.go:372` | test executes the reference binary it built itself (CWE-78) |
| `internal/server/mdm_scep_dynamic_served_test.go:266` | test executes a fixed local tool (CWE-78) |
| `internal/server/mdm_scep_dynamic_served_test.go:280` | test executes a fixed local tool (CWE-78) |
| `internal/server/pam_ad_rotation_served_test.go:176` | fixed stock client, exact owned directory DN and inherited password pipe; no shell (CWE-78) |
| `internal/server/pam_command_clickhouse_served_test.go:68` | stock curl against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_mongo_served_test.go:71` | stock Mongo shell against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_mysql_served_test.go:66` | stock client against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_redis_served_test.go:58` | stock Redis client against this test's owned tunnel (CWE-78) |
| `internal/server/pam_desktop_served_test.go:114` | fixed lab SSH daemon and test-owned configuration; no shell or credential arguments (CWE-78) |
| `internal/server/pam_desktop_served_test.go:397` | stock viewer and port from this owned CLI tunnel; no shell or upstream credential (CWE-78) |
| `internal/server/pam_desktop_served_test.go:406` | fixed tool and test-built public keyboard/window arguments, no shell (CWE-78) |
| `internal/server/pam_desktop_served_test.go:427` | fixed tool on the owned viewer display, no shell (CWE-78) |
| `internal/server/pam_desktop_served_test.go:469` | fixed tool on the owned viewer display, no shell (CWE-78) |
| `internal/server/pam_desktop_served_test.go:504` | generated owned database identifier, fixed local test server/tool, no shell (CWE-78) |
| `internal/server/pam_desktop_served_test.go:515` | drops only the exact database this test created, no shell (CWE-78) |
| `internal/server/pam_discovery_ad_served_test.go:32` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_discovery_ad_served_test.go:47` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_discovery_import_served_test.go:34` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_discovery_served_test.go:72` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_aws_console_served_test.go:63` | fixed local tool and already-approved fixture image (CWE-78) |
| `internal/server/pam_gateway_aws_console_served_test.go:199` | stock curl is confined to owned loopback gateway/federation fixtures; private body travels on stdin (CWE-78) |
| `internal/server/pam_gateway_aws_served_test.go:67` | pinned local fixture image, fixed script, host-owned credentials file (CWE-78) |
| `internal/server/pam_gateway_aws_served_test.go:73` | fixed docker tool, test-owned container and CLI-written credentials file (CWE-78) |
| `internal/server/pam_gateway_aws_served_test.go:126` | fixed local Docker tool and approved fixture image (CWE-78) |
| `internal/server/pam_gateway_aws_served_test.go:292` | fixed command inspects only AWS variables in the test-owned CLI container (CWE-78) |
| `internal/server/pam_gateway_azure_served_test.go:89` | stock curl uses only the test-owned credential-free gateway tunnel (CWE-78) |
| `internal/server/pam_gateway_clickhouse_served_test.go:39` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_clickhouse_served_test.go:143` | the stock curl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_fixture_test.go:491` | the stock ssh client against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_gcp_served_test.go:88` | stock curl uses only the test-owned credential-free gateway tunnel (CWE-78) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:175` | the stock kubectl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:198` | the stock kubectl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:57` | fixed pinned fixture image and arguments (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:67` | exact fixture-owned container id (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:69` | fixed fixture-owned files and container (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:74` | exact fixture-owned container id (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:77` | exact fixture-owned container id (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:94` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:130` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:203` | the stock mongosh against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:49` | exact container id returned by this fixture, fixed destination (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:58` | fixture-owned container, fixed chown/chmod arguments (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:76` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:205` | the stock mysql client against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_redis_served_test.go:35` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_gateway_redis_served_test.go:127` | the stock redis-cli against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_snowflake_served_test.go:101` | stock curl against the test-owned gateway tunnel (CWE-78) |
| `internal/server/pam_gateway_ssh_served_test.go:260` | the stock ssh client against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_ssh_served_test.go:295` | the stock ssh client against the test's own sshd (CWE-78) |
| `internal/server/pam_gateway_ssh_served_test.go:315` | the stock ssh client against the test's own tunnel (CWE-78) |
| `internal/server/pam_health_served_test.go:35` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_recording_served_test.go:197` | the stock ssh client against the test's own tunnel (CWE-78) |
| `internal/server/pam_recording_served_test.go:209` | the stock sftp client against the test's own tunnel (CWE-78) |
| `internal/server/pam_served_test.go:1031` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_served_test.go:1062` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_signin_served_test.go:43` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_signin_served_test.go:46` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_signin_served_test.go:51` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_signin_served_test.go:68` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_signin_served_test.go:504` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:154` | the lab's own OpenSSL binary and test-owned arguments (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:168` | the lab's own OpenSSL binary and test-owned arguments (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:205` | the lab's own OpenSSL binary (CWE-78) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:67` | docker with the lab's own arguments and the runner's image (CWE-78) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:93` | Docker's ID for this test's own container (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:323` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:377` | the test's own client, built by the toolchain that runs the test (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:397` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:426` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:544` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:597` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_spiffe_ssh_test.go:612` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:314` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:394` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:413` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:481` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:606` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_tsa_test.go:49` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/protocols_served_tsa_test.go:73` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/python_sdk_served_test.go:82` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/redfish_mockup_served_test.go:79` | the interpreter and checkout the CI lab names, fixed arguments (CWE-78) |
| `internal/server/registry_annotation_collect_served_test.go:34` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/registry_zstd_collect_served_test.go:33` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/revocation_openssl_test.go:225` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/sdk_registry_install_served_test.go:239` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/sdk_registry_install_served_test.go:285` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:44` | the runner's own lab cluster and node (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:134` | the runner's own lab cluster (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:177` | the runner's own lab cluster (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:38` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:48` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:49` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:51` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:52` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:60` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:90` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_repository_https_fixture_test.go:43` | fixed local Git tool (CWE-78) |
| `internal/server/secret_repository_https_fixture_test.go:52` | source and target are test-owned repositories (CWE-78) |
| `internal/server/secret_repository_private_clone_served_test.go:41` | the local git over the test's own repository (CWE-78) |
| `internal/server/secret_repository_private_clone_served_test.go:48` | the local git (CWE-78) |
| `internal/server/secret_repository_private_clone_served_test.go:221` | the local git over the test's own repository (CWE-78) |
| `internal/server/secret_scan_hooks_served_test.go:43` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_scan_hooks_served_test.go:51` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_scan_hooks_served_test.go:55` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_ldap_two_user_container_test.go:415` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_ldap_two_user_container_test.go:443` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:46` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:54` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:60` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:65` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:396` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mongo_two_user_container_test.go:422` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_mssql_two_user_lab_test.go:254` | fixed tool in the runner's lab container (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:53` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:56` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:61` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:81` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:428` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_static_rotation_unix_container_test.go:454` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_sync_signed_targets_served_test.go:135` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/service_account_ad_discovery_served_test.go:24` | fixed stock read-only LDAP client, owned account filter and protected credential reference; no shell or credential argv (CWE-78) |
| `internal/server/service_account_rotation_native_ad_test.go:124` | fixed read-only stock client and independently selected owned account; credential only in an inherited pipe, no shell or credential argv (CWE-78) |
| `internal/server/signer_token_command.go:55` | operator-configured token-helper command (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:50` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:290` | test builds the repository's own plugin (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:323` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:334` | test removes the container it started (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:337` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:396` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:438` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/spire_jwt_authorities_container_test.go:447` | test reads its own container's logs (CWE-78) |
| `internal/server/ssh_certificate_lease_served_test.go:62` | test executes a fixed local tool on its own temp files (CWE-78) |
| `internal/server/ssh_krl_adoption_served_test.go:34` | fixed ssh-keygen argv over a test-owned temp path |
| `internal/server/ssh_trust_fleet_openssh_test.go:64` | fixed operations on one owned SSH test container, with allowlisted public paths (CWE-78). |
| `internal/server/ssh_trust_fleet_openssh_test.go:81` | stock SSH against the owned container, with an exact host-key pin and public certificate (CWE-78). |
| `internal/server/ssh_trust_fleet_openssh_test.go:206` | stock reference signing with a disposable fixture key in a private test directory (CWE-78). |
| `internal/server/sshcollection_openssh_test.go:277` | stock client against an exact owned container with strict host identity and a disposable private test key (CWE-78). |
| `internal/server/sshcollection_openssh_test.go:287` | stock-client refusal probe forwards only toward the owned SSH test container, with the same strict host pin (CWE-78). |
| `internal/server/sts_deny_policy_served_test.go:35` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/tenant_approval_command.go:45` | operator-configured messenger command (CWE-78) |
| `internal/server/thirdparty_collect_served_test.go:154` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/token_exchange_lab_m4_test.go:36` | the runner's own lab cluster (CWE-78) |
| `internal/server/token_exchange_lab_m4_test.go:70` | the runner's own lab cluster (CWE-78) |
| `internal/server/validation_dns_stock_test.go:51` | fixed Docker test-harness operations bounded by a context deadline (CWE-78) |
| `internal/server/vault_compat_served_test.go:178` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/vault_compat_served_test.go:212` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:38` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:84` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/signing/helpers_test.go:50` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/signing/keyimport_multiprocess_test.go:140` | test reexecutes its exact test binary with a fixed selector (CWE-78) |
| `internal/signing/process_fds_linux_test.go:39` | exact owned test binary and fixed helper selector (CWE-78) |
| `internal/signing/rewrap_binary_test.go:59` | the test's own freshly built signer binary (CWE-78) |
| `internal/signing/rewrap_binary_test.go:160` | the test's own freshly built signer binary (CWE-78) |
| `internal/signing/rewrap_binary_test.go:165` | the test's own freshly built signer binary (CWE-78) |
| `internal/signing/rewrap_binary_test.go:173` | the test's own freshly built signer binary (CWE-78) |
| `internal/signing/static_test.go:41` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/signing/supervisor.go:72` | spawns the repo's own signer binary; AN-4 child-process mode (CWE-78) |
| `internal/signing/supervisor.go:323` | spawns the repo's own signer binary; AN-4 child-process mode (CWE-78) |
| `internal/succession/conformance/edition_test.go:44` | goBin is derived from runtime.GOROOT and every argument is fixed (CWE-78). |
| `internal/succession/conformance/edition_test.go:128` | fixed argv, no user input (CWE-78) |
| `internal/succession/conformance/int20_fullstack_test.go:1464` | executable/argv are fixed and ldflags contain only this test's base64 public key (CWE-78). |
| `internal/testutil/openssltest/openssltest.go:97` | test-support helper running the system openssl found above; not linked into served binaries (CWE-78) |
| `internal/tsa/http_test.go:48` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/tsa/http_test.go:75` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/tsa/tsa_rfc3161_test.go:128` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `scripts/perf/cmd/perfgate/main_test.go:32` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `scripts/perf/cmd/soakcapture/main_test.go:70` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `scripts/perf/cmd/soakgate/main_test.go:133` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/connector_substrate_test.go:306` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/external_ca_substrate_test.go:168` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/kmip_substrate_test.go:38` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/main.go:324` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/managed_key_manifest_test.go:666` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/managed_key_manifest_test.go:702` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/proof/launched.go:288` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/proof/launched.go:660` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/proof/launched.go:1508` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/proof/launched.go:1545` | exact gate-built signer and one reviewed operator mode (CWE-78) |
| `tools/dodcensus/proof/launched.go:1577` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/proof/proof.go:331` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1328` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1370` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1457` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/runtime_runner.go:1036` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/dodcensus/substrate_broker.go:247` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/notices/notices.go:451` | fixed command, fixed variable names (CWE-78) |
| `tools/notices/notices_test.go:115` | fixed test build (CWE-78) |
| `tools/notices/notices_test.go:165` | fixed test command (CWE-78) |
| `tools/pqclab/main.go:361` | developer tool running fixed toolchain commands over the repo (CWE-78) |
| `tools/trstctllint/repo_selftest_test.go:22` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/trstctllint/repo_selftest_test.go:111` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/trstctllint/repo_selftest_test.go:177` | test executes a fixed local tool or fixture it built itself (CWE-78) |

### G301 — CWE-276 Incorrect default permissions (directory) (68 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/cosign_listener_mtls_test.go:146` | deliberately loose, to prove it is tightened (CWE-276) |
| `cmd/trstctl/admin_key_backup_test.go:272` | the open folder that the command has to refuse (CWE-276) |
| `deploy/docker/dist_test.go:1251` | npm fixture tree in t.TempDir; mirrors a real package layout, nothing secret (CWE-276) |
| `ee/provider/oidc_login_keycloak_test.go:74` | the container's keycloak user must read the import directory (CWE-276) |
| `internal/agent/csitrust/driver.go:149` | the volume holds public CA certificates the pod's containers read (CWE-276) |
| `internal/agent/destination/fs_unix_test.go:79` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/discovery/discovery_test.go:270` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/discovery/privatekey_test.go:28` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:114` | the container's D-Bus runtime directory (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:57` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:176` | ancestors a root renderer accepts (CWE-276) |
| `internal/agent/sshdiscovery/sshdiscovery_test.go:26` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/sshkrl/install_test.go:117` | intentionally unsafe rollback-directory fixture must be rejected |
| `internal/agent/upgradeguard/consent.go:134` | the agent's own account reads it (CWE-276) |
| `internal/agent/upgradeguard/guard.go:477` | the agent reads the result (CWE-276) |
| `internal/agent/workloadapi/c0274_prepare_test.go:36` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/workloadapi/c0274_prepare_test.go:85` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/api/machine_sessions_served_test.go:58` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/api/openapi_golden_test.go:59` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/api/vault_compat_contract_test.go:246` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/ca/profilelint/profilelint_test.go:173` | non-secret fixture directory in t.TempDir (CWE-22, CWE-276) |
| `internal/crypto/secretfile/secretfile_test.go:103` | deliberately loose fixture dir; secretfile must refuse it (CWE-276) |
| `internal/dynsecret/providers_real_test.go:730` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/dynsecret/providers_real_test.go:733` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/dynsecret/providers_real_test.go:736` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/kms/tpm/swtpm_services_l2_test.go:35` | the container's D-Bus runtime directory (CWE-276) |
| `internal/projections/golden_events_test.go:107` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/projections/sshdiscovery_store_test.go:92` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:48` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:69` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:275` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:291` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/cmp/openssl_client_test.go:168` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/scep/sscep_client_test.go:196` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/acme_adcs_upstream_served_test.go:182` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/acme_adcs_upstream_served_test.go:224` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/agentchannel_served_test.go:1671` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/c0466_backup_file_mode_test.go:48` | the test plants a looser directory to prove it is tightened (CWE-276) |
| `internal/server/decoy_failed_login_served_test.go:35` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/decoy_kubernetes_kind_lab_q6o2_test.go:59` | the kind node reads the lab's audit configuration |
| `internal/server/java_sdk_served_test.go:45` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/mcp_authorization_keycloak_test.go:259` | the container's keycloak user must read the import directory (CWE-276) |
| `internal/server/pam_gateway_private_ca_served_test.go:64` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/pam_served_test.go:736` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:150` | a disposable lab certificate the Envoy container reads |
| `internal/server/protocols_served_stock_clients_test.go:51` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:94` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:747` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:761` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/protocols_served_tsa_test.go:192` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/secret_third_party_scan_served_test.go:172` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/secrets_rotation_served_test.go:2613` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/server.go:3909` | served CA certificate directory; the PEM is public material (CWE-276) |
| `internal/signing/socket_dir_symlink_test.go:24` | the loose mode IS the attack fixture this test defends against (CWE-276) |
| `internal/signing/socket_dir_symlink_test.go:58` | the wide mode IS the precondition this test proves gets narrowed (CWE-276) |
| `internal/stacksettings/stacksettings.go:124` | the folder of the public CA certificate |
| `internal/trustbundlecmd/trustbundlecmd.go:102` | build-time output path named by the image build (CWE-22) |
| `internal/tsa/http_test.go:103` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `scripts/perf/cmd/capacitycalibrate/main.go:137` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/perfgate/main.go:53` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/scalegate/main.go:52` | developer tool writing a run receipt; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/soakgate/main.go:209` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/spineburst/main.go:171` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `tools/dodcensus/main.go:1356` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `tools/notices/notices.go:289` | public files in a package (CWE-276) |
| `tools/pqclab/main.go:455` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `tools/trstctllint/eventsource/eventsource_test.go:98` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/trstctllint/idempotency/idempotency_test.go:238` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-276) |

### G302 — CWE-276 Incorrect default permissions (chmod) (100 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/cosign_listener_mtls_test.go:46` | deliberately loose test directory |
| `cmd/trstctl-agent/cosign_listener_mtls_test.go:149` | deliberately loose, to prove it is tightened (CWE-276) |
| `cmd/trstctl-agent/main.go:904` | 0700 on a directory: the execute bit is required to traverse it (CWE-276) |
| `cmd/trstctl-agent/signapprove_test.go:130` | the test needs a readable key file to prove it is refused |
| `cmd/trstctl-agent/sshtrust_link_test.go:42` | the mode that must be kept (CWE-276) |
| `cmd/trstctl-agent/tomcat_reload_test.go:84` | deliberately public disposable password fixture must be rejected before any request (CWE-276). |
| `cmd/trstctl-license/main_test.go:147` | regression fixture deliberately starts with an insecure mode to prove signing repairs it (CWE-276) |
| `cmd/trstctl/admin_key_backup_test.go:275` | the open folder that the command has to refuse (CWE-276) |
| `cmd/trstctl/c0466_backup_mode_unix_test.go:32` | intentionally loose old file proves the tightening (CWE-276) |
| `cmd/trstctl/ssh_request_file_test.go:49` | deliberately public test fixture must be rejected by the private-file gate |
| `ee/auditcompliance/report_dispatch_served_test.go:41` | owner execute is required to traverse this private test directory. |
| `ee/auditcompliance/report_worker_served_test.go:32` | owner execute is required to traverse this private test directory. |
| `ee/auditcompliance/report_worker_served_test.go:188` | owner execute is required to traverse this private test directory. |
| `ee/auditcompliance/report_worker_served_test.go:270` | owner execute is required to traverse this private test directory. |
| `ee/auditcompliance/report_worker_served_test.go:320` | owner execute is required to traverse this private test directory. |
| `ee/provider/reports_test.go:95` | owner execute is required to traverse this private test directory. |
| `internal/agent/csitrust/driver.go:165` | public CA certificates, read by any container user (CWE-276) |
| `internal/agent/destination/fs_unix_test.go:82` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_unix_test.go:28` | deliberately loosens the fixture key's mode; detecting exactly this is what the test proves (CWE-276) |
| `internal/agent/drift/drift_unix_test.go:53` | deliberately loosens the fixture key's mode; detecting exactly this is what the test proves (CWE-276) |
| `internal/agent/listenersessions/listenersessions_test.go:78` | a test directory restored so TempDir can remove it |
| `internal/agent/relay/host_detail_internal_test.go:77` | the refusal under test (CWE-276) |
| `internal/agent/relay/host_detail_internal_test.go:89` | the refusal under test (CWE-276) |
| `internal/agent/relay/managed_files_test.go:147` | the fault that this case looks for (CWE-276) |
| `internal/agent/relay/rollout_test.go:646` | the fault under test |
| `internal/agent/relay/starttls_stock_container_test.go:78` | the servers' own users read the certificates (CWE-276) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:96` | the tpm2 provider config is not secret (CWE-276) |
| `internal/agent/relay/upgradedownload.go:241` | the guard copies it before it installs it; 0700 keeps it private until then (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:28` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:61` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:67` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:73` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:188` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/replace_windows_test.go:41` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/upgradeguard/consent_custody_test.go:71` | the file that another account may write is what the test is about (CWE-276) |
| `internal/agent/upgradeguard/consent_custody_test.go:120` | the unsafe folder that the test is about (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:363` | the test loosens the file on purpose, to see it refused (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:463` | the test loosens the file on purpose, to see it refused (CWE-276) |
| `internal/agent/workloadapi/prepare_unix.go:50` | a DIRECTORY the agent owns: 0700 is the tightest mode that |
| `internal/cli/ssh_krl_host_job.go:67` | fixed names in the folder that the operator names (CWE-22, CWE-276) |
| `internal/cloudentitlements/awsiam/session_file_posix_test.go:21` | deliberate shared-file negative fixture; SessionFile must reject it (CWE-276) |
| `internal/cloudentitlements/bearerhttp/client_test.go:108` | negative fixture proves a public token file is refused (CWE-732) |
| `internal/connector/stock_proxy_test.go:150` | the server's own user reads the files (CWE-276) |
| `internal/crypto/kmswrap/external_kms_self_test.go:170` | deliberately world-writable to prove the refusal (CWE-732) |
| `internal/crypto/mtls/c0539_identity_key_unix_test.go:61` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/crypto/mtls/custody_other_test.go:36` | deliberate over-permissive negative fixture (CWE-276) |
| `internal/crypto/samltest/material_test.go:61` | deliberately unsafe test fixture must be refused |
| `internal/crypto/secretfile/custody_unix.go:17` | this is a directory; owner execute is required to traverse it, and 0700 grants nothing to group/other (CWE-276) |
| `internal/crypto/secretfile/custody_unix.go:24` | this is public certificate/trust material; group/other may read it but only the owner may write it (CWE-276) |
| `internal/crypto/secretfile/secretfile_test.go:106` | deliberately loose fixture mode; secretfile must refuse it (CWE-276) |
| `internal/crypto/secretfile/secretfile_test.go:109` | restores the fixture dir so t.TempDir cleanup can remove it (CWE-276) |
| `internal/firstrun/linkfile.go:51` | a directory needs the owner execute bit; 0700 is owner-only (CWE-732) |
| `internal/kms/tpm/swtpm_services_l2_test.go:210` | the tpm2 provider config is not secret (CWE-276) |
| `internal/objectstore/objectstore_test.go:310` | the test loosens the mode on purpose to prove a world-readable secret file is refused (CWE-276) |
| `internal/protocols/spiffe/private_socket_test.go:40` | directory execute bit is needed to reach the test socket |
| `internal/protocols/spiffe/private_socket_test.go:48` | deliberately unsafe directory is the rejected test input |
| `internal/protocols/spiffe/private_socket_test.go:51` | restore owner-only test directory for cleanup |
| `internal/protocols/spiffe/private_socket_test.go:67` | deliberately unsafe ancestor is the rejected test input |
| `internal/server/backup.go:2126` | a directory needs the owner execute bit; group and world bits are removed (CWE-276) |
| `internal/server/bundled_pg_start_test.go:127` | adversarial test anchor must be writable to prove the verifier rejects it (CWE-732) |
| `internal/server/bundled_pg_start_test.go:130` | restore the private directory's required execute bit (CWE-732) |
| `internal/server/bundled_pg_start_test.go:216` | the source is read-only, as a mount another user owns would be (CWE-732) |
| `internal/server/bundled_pg_start_test.go:219` | let TempDir remove it (CWE-732) |
| `internal/server/c0466_backup_file_mode_test.go:51` | the test loosens the directory to prove it is tightened (CWE-276) |
| `internal/server/change_set_kinds_served_test.go:38` | owner execute is required to traverse this private test directory. |
| `internal/server/console_downloads_served_test.go:83` | owner execute is required to traverse this private test directory. |
| `internal/server/crypto_risk_report_served_test.go:39` | owner execute is required to traverse this private test directory. |
| `internal/server/customer_assurance_report_served_test.go:59` | owner execute is required to traverse this private test directory. |
| `internal/server/evidence_reports_served_test.go:39` | owner execute is required to traverse this private test directory. |
| `internal/server/external_ca_config_test.go:206` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/managed_key_signer_config.go:27` | 0700 on a directory: the execute bit is required to traverse it (CWE-276) |
| `internal/server/private_workload_socket_test.go:30` | deliberately unsafe directory tests fail-closed startup |
| `internal/server/private_workload_socket_test.go:33` | restore owner-only test directory for cleanup |
| `internal/server/private_workload_socket_test.go:53` | owner-only socket fixture |
| `internal/server/private_workload_socket_test.go:106` | owner-only socket fixture before activation |
| `internal/server/private_workload_socket_test.go:149` | unsafe directory triggers the required fail-closed shutdown |
| `internal/server/private_workload_socket_test.go:152` | restore owner-only test directory for cleanup |
| `internal/server/protocols_served_tsa_test.go:201` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `internal/server/report_schedule_name_conflict_served_test.go:33` | owner execute is required to traverse this private test directory. |
| `internal/server/tenant_baseline_served_test.go:61` | owner execute is required to traverse this private test directory. |
| `internal/signing/legacy_audit_migration_test.go:171` | intentionally writable file proves the refusal (CWE-732) |
| `internal/signing/serve.go:295` | 0700 on a directory: the execute bit is required to traverse it (CWE-276) |
| `internal/signing/socket_dir_symlink_test.go:61` | deliberately widened so enforceExactSocketDirMode has something to tighten (CWE-276) |
| `internal/signing/socket_dir_symlink_test.go:79` | the world-writable mode is the case this test proves is refused (CWE-276) |
| `internal/signing/socket_mode_unix_test.go:209` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/signing/socket_mode_unix_test.go:247` | the test needs a group-readable directory to prove it is refused (CWE-276) |
| `internal/tsa/http_test.go:112` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `tools/dodcensus/proof/artifact_watch_linux_test.go:97` | adversarial mutation fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:1024` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:1044` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:1054` | deliberately unsafe fixture mode (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:1087` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/runtime_runner_test.go:198` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/runtime_runner_test.go:204` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/runtime_runner_test.go:221` | private fixture-directory mode is the behavior under test (CWE-276) |
| `tools/dodcensus/runtime_runner_test.go:247` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/substrate_broker_test.go:157` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/substrate_broker_test.go:163` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/substrate_broker_test.go:166` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/substrate_broker_test.go:293` | fixture mode in a test tempdir; the mode is part of the fixture (CWE-276) |

### G304 — CWE-22 Path traversal (file inclusion via variable) (1130 sites)

| Location | Reason |
|---|---|
| `clients/embedded/est_client_test.go:129` | test reads its own fixture/tempdir path (CWE-22) |
| `clients/signing/cmd/trstctl-ksp-register/main.go:79` | the administrator names the DLL to install |
| `clients/signing/cmd/trstctl-ksp-register/signtool_windows_test.go:193` | this test binary, an unsigned executable to sign |
| `clients/signing/trstctlsign/client.go:52` | the operator names the token file |
| `clients/signing/trstctlsign/client.go:101` | the operator names the CA bundle |
| `clients/terraform/internal/terraformprovider/client.go:141` | operator-selected public trust bundle (CWE-22) |
| `cmd/trstctl-agent/cosign_attach.go:90` | explicitly configured public key |
| `cmd/trstctl-agent/cosign_attach.go:101` | explicitly configured public key |
| `cmd/trstctl-agent/cosign_attach.go:296` | operator-configured local path from the agent's own config (CWE-22) |
| `cmd/trstctl-agent/csisecrets.go:30` | the operator's --csi-secrets-config (CWE-22) |
| `cmd/trstctl-agent/csisecrets.go:50` | operator-configured CA bundle (CWE-22) |
| `cmd/trstctl-agent/distrust.go:23` | operator-supplied agent flag naming a local distrust list (CWE-22) |
| `cmd/trstctl-agent/edgeca.go:140` | explicit operator file path |
| `cmd/trstctl-agent/edgeca.go:152` | explicit operator file path |
| `cmd/trstctl-agent/edgeca.go:214` | explicit operator file path |
| `cmd/trstctl-agent/edgeca.go:336` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/edgeca.go:414` | operator-configured journal path on the agent's own host (CWE-22) |
| `cmd/trstctl-agent/edgeca.go:457` | directory of the operator-selected output, synced after an atomic rename |
| `cmd/trstctl-agent/edgeca.go:480` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/edgeca.go:490` | operator-configured local handle path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/edgeca_pkcs11_attest_test.go:43` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_pkcs11_attest_test.go:77` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_pkcs11_softhsm_real_test.go:53` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_pkcs11_softhsm_real_test.go:91` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_provider.go:62` | explicit operator-owned device secret path (CWE-22) |
| `cmd/trstctl-agent/edgeca_test.go:61` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_test.go:122` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_test.go:242` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_test.go:253` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/edgeca_test.go:335` | exact test tempdir sentinel |
| `cmd/trstctl-agent/edgeca_test.go:338` | exact test tempdir output |
| `cmd/trstctl-agent/edgejournal_upload.go:83` | operator-configured journal path on the agent's own host (CWE-22) |
| `cmd/trstctl-agent/edgejournal_upload.go:135` | the agent's own upload record beside its journal (CWE-22) |
| `cmd/trstctl-agent/edgerenew.go:69` | operator-configured delegation certificate path on the agent's own host (CWE-22) |
| `cmd/trstctl-agent/edgerenew.go:125` | explicit operator file path |
| `cmd/trstctl-agent/edgerenew.go:161` | explicit operator file path |
| `cmd/trstctl-agent/edgerenew_test.go:104` | the test's own temp file (CWE-22) |
| `cmd/trstctl-agent/edgerenew_test.go:133` | the test's own temp file (CWE-22) |
| `cmd/trstctl-agent/enroll_trust_reload.go:64` | the operator's own public CA bundle (CWE-22) |
| `cmd/trstctl-agent/factory.go:69` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/factory.go:84` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/factory.go:101` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/factory.go:118` | derived from the operator-configured journal path (CWE-22) |
| `cmd/trstctl-agent/factory.go:161` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/factory.go:240` | operator-configured local path from the agent's own flags (CWE-22) |
| `cmd/trstctl-agent/factory_test.go:32` | t.TempDir path (CWE-22) |
| `cmd/trstctl-agent/found_inventory_posture_test.go:17` | a fixed test fixture, named by the test itself (CWE-22) |
| `cmd/trstctl-agent/inventory_hostcrypto.go:89` | operator-configured keystore password file (CWE-22) |
| `cmd/trstctl-agent/inventory_key_file_names_test.go:36` | a file of this test (CWE-22) |
| `cmd/trstctl-agent/keycopy_cmd.go:100` | the administrator names the state folder (CWE-22) |
| `cmd/trstctl-agent/main.go:967` | configured public enrollment trust (CWE-22) |
| `cmd/trstctl-agent/main.go:1632` | operator-supplied PIN file path, read at their instruction (CWE-22) |
| `cmd/trstctl-agent/module_cmd.go:55` | the publisher names the directory (CWE-22) |
| `cmd/trstctl-agent/module_cmd.go:87` | the publisher's own module (CWE-22) |
| `cmd/trstctl-agent/module_cmd.go:91` | the publisher's own manifest (CWE-22) |
| `cmd/trstctl-agent/module_cmd.go:109` | the publisher's own key file (CWE-22) |
| `cmd/trstctl-agent/module_cmd_test.go:113` | a file of this repository (CWE-22) |
| `cmd/trstctl-agent/observe.go:105` | the operator names the capture file on the command line (CWE-22) |
| `cmd/trstctl-agent/pluginruntime.go:217` | operator-supplied trust key path (CWE-22) |
| `cmd/trstctl-agent/pluginruntime.go:487` | operator-supplied runtime configuration path (CWE-22) |
| `cmd/trstctl-agent/pluginruntime.go:514` | operator-supplied public issuer certificate (CWE-22) |
| `cmd/trstctl-agent/pluginruntime.go:544` | operator-supplied public issuer certificate (CWE-22) |
| `cmd/trstctl-agent/relaychannel.go:64` | operator-configured CA bundle (CWE-22) |
| `cmd/trstctl-agent/relayloop.go:209` | explicit operator-supplied CA path, parsed as public PEM trust only (CWE-22). |
| `cmd/trstctl-agent/role_grant_renewal_test.go:152` | the test's own temp file (CWE-22) |
| `cmd/trstctl-agent/secretrender.go:23` | the operator's --secret-render-config (CWE-22) |
| `cmd/trstctl-agent/secretrender.go:43` | operator-configured CA bundle (CWE-22) |
| `cmd/trstctl-agent/service_windows.go:61` | fixed name in the agent's own log folder (CWE-22) |
| `cmd/trstctl-agent/signapprove.go:44` | operator-named policy file (CWE-22) |
| `cmd/trstctl-agent/signapprove.go:86` | operator-named key file (CWE-22) |
| `cmd/trstctl-agent/signapprove.go:122` | operator-named log file (CWE-22) |
| `cmd/trstctl-agent/signapprove.go:192` | operator-named key file (CWE-22) |
| `cmd/trstctl-agent/signapprove_test.go:107` | a path under this test's temp dir |
| `cmd/trstctl-agent/ssh_trust_fleet_policy.go:71` | operator-pinned host-local public CA path (CWE-22). |
| `cmd/trstctl-agent/ssh_trust_fleet_policy.go:168` | resolved operator-pinned executable, read only to bind its public digest (CWE-22). |
| `cmd/trstctl-agent/sshkrl.go:51` | operator-selected public KRL input |
| `cmd/trstctl-agent/sshkrl_reset.go:43` | operator-named key file (CWE-22) |
| `cmd/trstctl-agent/sshkrl_reset.go:95` | operator-named public key file (CWE-22) |
| `cmd/trstctl-agent/sshkrl_test.go:24` | test fixture path created under t.TempDir |
| `cmd/trstctl-agent/sshkrl_test.go:67` | test fixture target under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch.go:196` | the operator's absolute RevokedKeys path, read back for the receipt |
| `cmd/trstctl-agent/sshkrl_watch.go:247` | operator-selected CA bundle for this exact HTTPS origin |
| `cmd/trstctl-agent/sshkrl_watch_test.go:37` | test-only path under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch_test.go:88` | test-only target under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch_test.go:116` | test-only target under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch_test.go:154` | test-only target under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch_test.go:333` | test-only path under t.TempDir |
| `cmd/trstctl-agent/sshkrl_watch_test.go:343` | test-only path under t.TempDir |
| `cmd/trstctl-agent/sshtrust.go:99` | operator-configured local path from the agent's own config (CWE-22) |
| `cmd/trstctl-agent/sshtrust.go:150` | the sshd file the operator configured, opened to copy its access list |
| `cmd/trstctl-agent/sshtrust_link_test.go:38` | a file that this test made (CWE-22) |
| `cmd/trstctl-agent/upgrade.go:135` | operator-configured trust bundle (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows.go:70` | this program (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows.go:75` | fixed name under the guard's folder (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows.go:169` | fixed name under the guard's folder (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:132` | built by this test (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:208` | names of this test and of the guard (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:431` | built by this test (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:501` | fixed name of the guard (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:521` | the agent's log (CWE-22) |
| `cmd/trstctl-authority/main.go:249` | a file that the operator named (CWE-22) |
| `cmd/trstctl-license/aud56_test.go:35` | licensePath is created inside this test's TempDir (CWE-22). |
| `cmd/trstctl-license/c0201_genkey_test.go:30` | test temp file (CWE-22) |
| `cmd/trstctl-license/main.go:153` | vendor operator explicitly selects the local CLI output path (CWE-22) |
| `cmd/trstctl-license/main.go:291` | operator-named output path of an offline vendor tool (CWE-22) |
| `cmd/trstctl-signer/agent_trust_provision.go:36` | explicit operator-selected public input |
| `cmd/trstctl-signer/agent_trust_provision.go:173` | explicit operator-selected public input |
| `cmd/trstctl-signer/offline.go:108` | fixed public-kit path beneath the operator-selected offline vault (CWE-22) |
| `cmd/trstctl-signer/offline.go:173` | operator-selected local offline input file (CWE-22) |
| `cmd/trstctl-signer/offline.go:201` | operator-selected owner-only custodian key file (CWE-22) |
| `cmd/trstctl-signer/offline.go:205` | operator-selected create-new offline output file (CWE-22) |
| `cmd/trstctl-signer/offline.go:311` | operator-selected public CSR input file (CWE-22) |
| `cmd/trstctl-signer/offline_pcas_test.go:45` | path is under t.TempDir from this test's keygen (CWE-22) |
| `cmd/trstctl-signer/offline_pcas_test.go:330` | test helper reads only t.TempDir fixture paths (CWE-22) |
| `cmd/trstctl-signer/rewrap.go:176` | operator-configured key store path |
| `cmd/trstctl-signer/rewrap_test.go:93` | test-only path under t.TempDir |
| `cmd/trstctl-signer/rewrap_test.go:291` | test-only path under t.TempDir |
| `cmd/trstctl-signer/rewrap_test.go:304` | test-only path under t.TempDir |
| `cmd/trstctl-signer/rewrap_test.go:332` | test-only path under t.TempDir |
| `cmd/trstctl-signer/rewrap_test.go:339` | test-only path under t.TempDir |
| `cmd/trstctl/admin_key_backup_test.go:136` | a file of this test (CWE-22) |
| `cmd/trstctl/admin_key_backup_test.go:203` | the kit that this test made (CWE-22) |
| `cmd/trstctl/agent_trust_bundle.go:53` | a configured public certificate, parsed before export (CWE-22) |
| `cmd/trstctl/backup_cmd_test.go:46` | test reads its own fixture/tempdir path (CWE-22) |
| `cmd/trstctl/backup_cmd_test.go:64` | test reads its own fixture/tempdir path (CWE-22) |
| `cmd/trstctl/backup_cmd_test.go:111` | test reads a fixed repository artifact (CWE-22) |
| `cmd/trstctl/c0466_backup_mode_unix_test.go:19` | test creates a file under t.TempDir (CWE-22) |
| `cmd/trstctl/connector.go:155` | the operator names their reviewed public preview file (CWE-22) |
| `cmd/trstctl/connector.go:250` | the operator names their reviewed public preview file (CWE-22) |
| `cmd/trstctl/connector.go:388` | the operator explicitly names the public trust-bundle path (CWE-22) |
| `cmd/trstctl/demo.go:280` | this listener's configured public certificate (CWE-22) |
| `cmd/trstctl/ee_attach.go:521` | operator-supplied path to their own IdP's JWKS (CWE-22) |
| `cmd/trstctl/ee_attach.go:551` | operator-supplied path to their own IdP's JWKS (CWE-22) |
| `cmd/trstctl/ee_attach.go:561` | operator-configured client secret file (CWE-22) |
| `cmd/trstctl/ee_attach.go:627` | operator-pinned local IdP metadata, validated as configuration. |
| `cmd/trstctl/main.go:925` | the configured public certificate of this process's own listener (CWE-22) |
| `cmd/trstctl/main_test.go:42` | the path is constructed from this test's private temporary directory |
| `cmd/trstctl/main_test.go:55` | read back the same test-owned key path to prove no overwrite occurred |
| `cmd/trstctl/nats_key_test.go:34` | read the test-owned secret path to prove restart stability (CWE-22) |
| `cmd/trstctl/nats_key_test.go:39` | task-owned event MAC fixture (CWE-22) |
| `cmd/trstctl/nats_key_test.go:47` | read the same test-owned secret path (CWE-22) |
| `cmd/trstctl/nats_key_test.go:52` | task-owned event MAC fixture (CWE-22) |
| `cmd/trstctl/person_decisions_test.go:163` | the repository's own source files (CWE-22) |
| `cmd/trstctl/person_decisions_test.go:219` | the test's own recorded decisions (CWE-22) |
| `cmd/trstctl/ssh.go:196` | operator-selected local proof file is matched to the checked private regular inode before reading |
| `cmd/trstctl/stack.go:114` | the private copy of the key that this process just wrote |
| `cmd/trstctl/stack.go:159` | the file created above |
| `cmd/trstctl/stack.go:388` | the private scratch file just written |
| `cmd/trstctl/stack.go:403` | operator-configured path of the stack's own volume |
| `cmd/trstctl/stack_test.go:65` | test-only path under t.TempDir |
| `cmd/trstctl/stack_test.go:78` | test-only path under t.TempDir |
| `cmd/trstctl/stack_test.go:91` | test-only path under t.TempDir |
| `cmd/trstctl/stack_test.go:199` | test-only path under t.TempDir |
| `cmd/trstctl/stack_test.go:213` | test-only path under t.TempDir |
| `deploy/demo/aud66_test.go:105` | fixed repository test path (CWE-22) |
| `deploy/demo/demo_test.go:76` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:100` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:215` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:297` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:367` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:465` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:580` | test reads the repo's own workflow (CWE-22) |
| `deploy/deploycheck_test.go:612` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `deploy/deploycheck_test.go:703` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:772` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:867` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:896` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:934` | test reads its own repository source file. |
| `deploy/deploycheck_test.go:1088` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1094` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1100` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1163` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1253` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1441` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/deploycheck_test.go:1692` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/docker/alpine_packages_test.go:189` | the test's own temp directory (CWE-22) |
| `deploy/docker/context_size_test.go:28` | fixed filename below this test's private t.TempDir (CWE-22). |
| `deploy/docker/dist_test.go:26` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/docker/dist_test.go:1338` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/docker/reproducible_test.go:35` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/docker/saml_local_module_inputs_test.go:23` | fixed repository Dockerfile list (CWE-22) |
| `deploy/helm/airgap_bundle_test.go:62` | bundle is created inside this test's TempDir (CWE-22). |
| `deploy/helm/airgap_bundle_test.go:69` | bundle is created inside this test's TempDir (CWE-22). |
| `deploy/helm/airgap_bundle_test.go:186` | the call log path is created inside this test's private temporary directory. |
| `deploy/helm/airgap_bundle_test.go:200` | the bundle path is created inside this test's private temporary directory. |
| `deploy/helm/airgap_bundle_test.go:218` | the archive is produced inside this test's private temporary directory. |
| `deploy/helm/airgap_bundle_test.go:278` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `deploy/helm/airgap_bundle_test.go:294` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/helm/airgap_bundle_test.go:340` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/helm/airgap_image_binding_test.go:52` | the call log is inside this test's private temporary directory (CWE-22) |
| `deploy/helm/airgap_image_binding_test.go:138` | the call log is inside this test's private temporary directory (CWE-22) |
| `deploy/helm/airgap_image_binding_test.go:153` | the bundle is inside this test's private temporary directory (CWE-22) |
| `deploy/helm/helm_docs_commands_test.go:126` | reads the repo's own docs pages from a walked list (CWE-22) |
| `deploy/helm/helm_test.go:1261` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/helm/helm_test.go:1317` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/helm/signer_hsm_test.go:157` | the test's own golden file (CWE-22) |
| `deploy/iac/iac_test.go:239` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/iac/iac_test.go:250` | test reads its own shipped example (CWE-22) |
| `deploy/iac/iac_test.go:305` | test reads its own shipped example (CWE-22) |
| `deploy/kubernetes/manifests_test.go:628` | two fixed files of this repository (CWE-22) |
| `deploy/kubernetes/manifests_test.go:650` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/kubernetes/manifests_test.go:668` | test reads its own fixture/tempdir path (CWE-22) |
| `deploy/linux/allow_service_keycopy_test.go:23` | the profile in this test's folder (CWE-22) |
| `deploy/linux/allow_service_keycopy_test.go:32` | the profile in this test's folder (CWE-22) |
| `deploy/linux/allow_service_keycopy_test.go:60` | the profile in this test's folder (CWE-22) |
| `deploy/linux/allow_service_record_test.go:105` | the record the script wrote in this test's folder |
| `deploy/linux/allow_service_record_test.go:118` | the log that this test's own stand-in wrote (CWE-22) |
| `deploy/linux/allow_service_record_test.go:156` | the profile the script wrote in this test's folder |
| `deploy/linux/linux_test.go:20` | the test reads a packaging file by a path fixed in this repository (CWE-22) |
| `deploy/local-oidc/oidc_test.go:309` | paths are exact children of t.TempDir (CWE-22) |
| `docs/ai_surface_placement_test.go:27` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/aud56_test.go:64` | name comes from the fixed documentation manifest in this test (CWE-22). |
| `docs/aud58_test.go:15` | name comes from the fixed documentation manifest in this test (CWE-22). |
| `docs/aud65_test.go:18` | name comes from the fixed documentation manifest in this test (CWE-22). |
| `docs/cli_commands_exist_test.go:81` | this repository's own source (CWE-22) |
| `docs/console_menu_names_test.go:64` | repository documentation (CWE-22) |
| `docs/deferred_wipe_guard_test.go:47` | walking the repo's own tree (CWE-22) |
| `docs/docker_acceptance_deadline_test.go:24` | test reads a fixed repository path (CWE-22) |
| `docs/docker_acceptance_deadline_test.go:40` | test reads a fixed repository path (CWE-22) |
| `docs/doctor_doc_test.go:33` | fixed literal list of the repo's own committed doctor sources; no external input reaches this path (CWE-22) |
| `docs/edition_ledger_test.go:97` | test reads the repository's own documentation (CWE-22) |
| `docs/edition_ledger_test.go:130` | test reads the repository's own documentation and console catalog (CWE-22) |
| `docs/embedded_postgres_teardown_test.go:46` | walks this repository's own test sources (CWE-22) |
| `docs/est_differential_test.go:190` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/fuzz_shim_guard_test.go:369` | this repository's own test sources (CWE-22) |
| `docs/nolint_gosec_guard_test.go:90` | test reads a path listed by this repository's own git index (CWE-22) |
| `docs/operational_transfer_test.go:64` | test reads its own fixture/tempdir path (CWE-22) |
| `docs/protect_guards_completeness_test.go:293` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:966` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:1032` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/protect_guards_test.go:5248` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `docs/provenance/authorship_test.go:38` | fixed sibling path inside the package's own directory (CWE-22) |
| `docs/provenance/authorship_test.go:103` | test walks the repo's own checkout; no hostile symlink exposure (CWE-22, CWE-367) |
| `docs/rego_examples_test.go:38` | a page of this repository's documentation (CWE-22) |
| `docs/retired_names_test.go:50` | the walk stays inside the fixed source folders of this repository (CWE-22). |
| `docs/rule_examples_test.go:35` | a file of this repository, found by the walk below (CWE-22) |
| `docs/sdk_registry_claims_test.go:44` | a page in this checkout (CWE-22) |
| `ee/auditcompliance/retention.go:57` | the archive path built above under the operator's archive dir (CWE-22) |
| `ee/auditcompliance/retention_download_test.go:82` | the test's own archive (CWE-22) |
| `ee/auditcompliance/retention_download_test.go:147` | the test's own archive (CWE-22) |
| `ee/auditcompliance/retention_test.go:358` | glob is restricted to this test's private temporary archive directory. |
| `ee/billing/evidence_test.go:150` | test reads repo source files it names itself (CWE-22) |
| `ee/enterpriseauth/builders.go:396` | the operator-configured CA bundle path (CWE-22) |
| `ee/enterpriseauth/ntlm.go:388` | operator-configured public certificate path (CWE-22) |
| `ee/enterpriseauth/scim_config.go:63` | the operator's own configured CA file (CWE-22) |
| `ee/kms/wrapadapter/adapter.go:282` | operator-named adapter configuration (CWE-22) |
| `ee/kms/wrapadapter/localstack_signer_test.go:109` | the test's own key store (CWE-22) |
| `ee/kms/wrapadapter/softhsm_signer_real_test.go:74` | the test's own key store (CWE-22) |
| `ee/managedkeys/signerwiring/tenantkek.go:82` | path is the signer operator's explicit local configuration file, never remote input (CWE-22). |
| `ee/managedkeys/signerwiring/tenantkek.go:224` | the signer operator's configured wrapped-key file, never remote input (CWE-22). |
| `ee/managedkeys/signerwiring/tenantkek_kms_test.go:69` | the fixture adapter's log in the test tempdir (CWE-22) |
| `ee/managedkeys/signerwiring/wiring.go:147` | path is the signer operator's explicit local configuration file, never remote input (CWE-22). |
| `internal/agent/csisecrets/driver_test.go:259` | the test's own temp file (CWE-22) |
| `internal/agent/csisecrets/driver_test.go:288` | the test's own temp file (CWE-22) |
| `internal/agent/csisecrets/driver_test.go:425` | the test's own temp file (CWE-22) |
| `internal/agent/csisecrets/driver_test.go:660` | the test's own temp file (CWE-22) |
| `internal/agent/csitrust/driver.go:153` | path is the kubelet's target directory joined with a validated file name (CWE-22) |
| `internal/agent/csitrust/driver_test.go:120` | the file the driver wrote under this test's temp dir (CWE-22) |
| `internal/agent/decoy/decoy.go:91` | the agent's own decoy state file (CWE-22) |
| `internal/agent/decoy/decoy_test.go:38` | the test's own decoy (CWE-22) |
| `internal/agent/decoy/decoy_test.go:56` | the test's own file (CWE-22) |
| `internal/agent/decoy/watch_linux.go:205` | the kernel's process table (CWE-22) |
| `internal/agent/desktop/stock_served_test.go:137` | owned unique task filename under the fixed lab account home (CWE-22) |
| `internal/agent/desktop/stock_served_test.go:154` | exact child PID and fixed metadata filenames created by this test (CWE-22) |
| `internal/agent/destination/destination_test.go:49` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/destination/destination_test.go:53` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/destination/destination_test.go:81` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/destination/destination_test.go:88` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/discovery/cryptopolicy.go:120` | the host's own crypto policy files under a fixed root (CWE-22) |
| `internal/agent/discovery/keystore_jceks_test.go:22` | the test reads its own fixtures (CWE-22) |
| `internal/agent/discovery/mcpconfig.go:136` | the agent inventories operator-configured roots; reading discovered paths is the product function (CWE-22, CWE-367) |
| `internal/agent/discovery/pkcs11_softhsm_container_test.go:96` | the repository's own go.mod under the test's computed repo root (CWE-22) |
| `internal/agent/discovery/special_files_unix_test.go:31` | test-owned FIFO opened only to unblock a failed regression |
| `internal/agent/discovery/special_files_unix_test.go:134` | test-owned FIFO opened only to unblock a failed regression |
| `internal/agent/drift/drift_test.go:127` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/drift/drift_test.go:184` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/drift/drift_test.go:209` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/drift/drift_test.go:244` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/k8s/signer.go:68` | operator-configured credential file (CWE-22) |
| `internal/agent/k8s/token_health.go:188` | operator-configured credential file (CWE-22) |
| `internal/agent/listenersessions/proc.go:111` | a fixed proc table under the agent's proc root |
| `internal/agent/listenersessions/proc.go:174` | a fixed proc file under the agent's proc root |
| `internal/agent/listenersessions/proc.go:200` | a fixed proc file under the agent's proc root |
| `internal/agent/mcp_inventory.go:38` | the agent's own state file (CWE-22) |
| `internal/agent/observe/fragments_test.go:18` | the test reads its own fixture (CWE-22) |
| `internal/agent/observe/pcapng_test.go:19` | the test reads its own fixture (CWE-22) |
| `internal/agent/observe/udp_capture_test.go:17` | the test reads its own fixture (CWE-22) |
| `internal/agent/relay/adcsdatabase_test.go:90` | test-owned temp file (CWE-22). |
| `internal/agent/relay/adcsdatabase_test.go:306` | test-owned temp file (CWE-22). |
| `internal/agent/relay/adcsrevoke_test.go:67` | test-owned temp file (CWE-22). |
| `internal/agent/relay/c0126_trust_anchor_text_test.go:63` | inside this test's TempDir (CWE-22). |
| `internal/agent/relay/deploy_failure_log.go:93` | the operator's own flag (CWE-22) |
| `internal/agent/relay/deploy_failure_log.go:167` | the operator's own flag (CWE-22) |
| `internal/agent/relay/deploy_failure_log_keep_test.go:72` | the test's own temp file (CWE-22) |
| `internal/agent/relay/files_connector_test.go:72` | fixed names below t.TempDir (CWE-22) |
| `internal/agent/relay/held_key_test.go:121` | a file in the test's own folder (CWE-22) |
| `internal/agent/relay/host_key_tpm.go:109` | the operator's host profile names it (CWE-22) |
| `internal/agent/relay/host_key_tpm.go:117` | the operator's host profile names it (CWE-22) |
| `internal/agent/relay/host_key_tpm.go:151` | the operator's host profile names it (CWE-22) |
| `internal/agent/relay/host_pqc_predecessor_test.go:47` | test-owned directory (CWE-22) |
| `internal/agent/relay/host_renew_expired_test.go:112` | test-owned directory |
| `internal/agent/relay/host_renew_pending.go:162` | validated agent-local state directory |
| `internal/agent/relay/host_renew_pending_replay_test.go:56` | test-owned directory |
| `internal/agent/relay/hostexec.go:175` | operator-supplied profile path, read at their instruction (CWE-22) |
| `internal/agent/relay/hostexec.go:198` | operator-supplied profile path, read at their instruction (CWE-22) |
| `internal/agent/relay/hostexec.go:285` | operator-supplied profile path, read at their instruction (CWE-22) |
| `internal/agent/relay/hostexec_haproxy_guard_test.go:208` | private test directory and fixed path (CWE-22) |
| `internal/agent/relay/hostposture_store_test.go:34` | test-owned directory |
| `internal/agent/relay/hostrenew_tpm_test.go:140` | owned fixture log (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:270` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:438` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:565` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:566` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:583` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrenew_tpm_test.go:588` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/hostrollback.go:993` | validated agent-local state directory (CWE-22) |
| `internal/agent/relay/hostrollback_test.go:46` | test-owned temporary directory (CWE-22) |
| `internal/agent/relay/hostrollback_test.go:193` | test-owned state root (CWE-22) |
| `internal/agent/relay/hostrollback_test.go:300` | test-owned state root (CWE-22) |
| `internal/agent/relay/k8ssecret_kind_e2e_test.go:84` | the cluster CA file the kind job exports (CWE-22) |
| `internal/agent/relay/keycopy_consent.go:78` | the operator's own host profile (CWE-22) |
| `internal/agent/relay/linked_predecessor_test.go:69` | a file of this test (CWE-22) |
| `internal/agent/relay/managed_files.go:78` | fixed name inside the agent's own state directory (CWE-22) |
| `internal/agent/relay/managed_files_unix.go:24` | a path this agent installed under its host profile's roots (CWE-22) |
| `internal/agent/relay/managed_files_windows.go:20` | a path this agent installed under its host profile's roots (CWE-22) |
| `internal/agent/relay/mysql_verification_test.go:194` | p is one of two fixed filenames under t.TempDir, with no external input (CWE-22). |
| `internal/agent/relay/plugin_c0444_statement_test.go:40` | owned fixture under t.TempDir (CWE-22) |
| `internal/agent/relay/plugin_c0444_statement_test.go:53` | owned fixture under t.TempDir (CWE-22) |
| `internal/agent/relay/plugin_modules.go:43` | the operator's own approval record beside the agent key (CWE-22) |
| `internal/agent/relay/plugins.go:257` | operator-configured plugin directory (CWE-22) |
| `internal/agent/relay/plugins.go:261` | sibling of an operator-configured module (CWE-22) |
| `internal/agent/relay/plugins.go:269` | sibling of an operator-configured module (CWE-22) |
| `internal/agent/relay/plugins.go:274` | sibling of an operator-configured module (CWE-22) |
| `internal/agent/relay/postgresql_verification_test.go:158` | p is one of two fixed filenames under t.TempDir, with no external input (CWE-22). |
| `internal/agent/relay/purge_places_test.go:23` | a file that this test made in its own folder (CWE-22) |
| `internal/agent/relay/recovery_check.go:282` | the host operator's own pinned executable from the host profile (CWE-22) |
| `internal/agent/relay/relay_test.go:855` | certPath is created beneath this test's private t.TempDir, |
| `internal/agent/relay/relay_test.go:1292` | callers pass paths created inside this test package's t.TempDir fixtures (CWE-22). |
| `internal/agent/relay/rollback_test.go:225` | test-owned temporary path (CWE-22) |
| `internal/agent/relay/selfupgrade_test.go:183` | test reads its own tempdir fixture path (CWE-22) |
| `internal/agent/relay/selfupgrade_test.go:187` | test reads its own tempdir fixture path (CWE-22) |
| `internal/agent/relay/selfupgrade_test.go:273` | the test reads its own temp fixture (CWE-22) |
| `internal/agent/relay/starttls_stock_container_test.go:87` | the test's own directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:165` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:188` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:299` | the container's nginx log and the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:369` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:432` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:483` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:121` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:143` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:321` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:331` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:335` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:409` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:418` | the test's own temp directory (CWE-22) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:474` | the container's service logs (CWE-22) |
| `internal/agent/relay/tomcat_activation_test.go:49` | fixed filenames below t.TempDir, no external input (CWE-22). |
| `internal/agent/relay/trust_distrusted_test.go:17` | a fixed test fixture directory, named by the test itself (CWE-22) |
| `internal/agent/relay/trust_test.go:49` | path is created inside this test's TempDir (CWE-22). |
| `internal/agent/relay/trust_test.go:74` | path is created inside this test's TempDir (CWE-22). |
| `internal/agent/relay/upgradedownload.go:185` | a fixed name, with the digest, in the guard's inbox (CWE-22) |
| `internal/agent/relay/upgradedownload.go:227` | the file just written (CWE-22) |
| `internal/agent/relay/upgradedownload_test.go:58` | the test reads its own temp fixture (CWE-22) |
| `internal/agent/secretinject/secretinject.go:179` | the agent inventories operator-configured roots; reading discovered paths is the product function (CWE-22) |
| `internal/agent/secretinject/secretinject_test.go:26` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/secretinject/secretinject_test.go:56` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:118` | the test's own temporary directory (CWE-22) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:140` | the test's own temporary directory (CWE-22) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:157` | the test's own temporary directory (CWE-22) |
| `internal/agent/secretrender/harden_other.go:28` | operator-configured pid file, opened with O_NOFOLLOW (CWE-22) |
| `internal/agent/secretrender/harden_windows.go:12` | operator-configured pid file (CWE-22) |
| `internal/agent/secretrender/lease_renew_test.go:117` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/lease_reuse_test.go:59` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/lease_test.go:106` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/lease_test.go:130` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/login.go:86` | operator-configured workload credential file (CWE-22) |
| `internal/agent/secretrender/ownership_unix_test.go:78` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/replace_windows_test.go:49` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/replacement_test.go:53` | this test reads only its own temporary renderer destination (CWE-22) |
| `internal/agent/secretrender/replacement_test.go:82` | this test reads only its own temporary renderer destination (CWE-22) |
| `internal/agent/secretrender/restrict_windows_test.go:70` | the test's own file (CWE-22) |
| `internal/agent/secretrender/secretrender.go:403` | the renderer's own state directory and a validated template name (CWE-22) |
| `internal/agent/secretrender/secretrender.go:902` | a fresh random name beside the configured destination (CWE-22) |
| `internal/agent/secretrender/secretrender.go:944` | the destination's own directory (CWE-22) |
| `internal/agent/secretrender/secretrender.go:1056` | operator-configured token file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:83` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:142` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:154` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:175` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:230` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/secretrender_test.go:258` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/service_reload_windows_test.go:36` | the owning test's marker file, passed by that test (CWE-22) |
| `internal/agent/secretrender/service_reload_windows_test.go:134` | the test's own temp file (CWE-22) |
| `internal/agent/secretrender/service_reload_windows_test.go:138` | the test's own temp file (CWE-22) |
| `internal/agent/servicelog/file.go:36` | fixed name in the agent's own log folder (CWE-22) |
| `internal/agent/servicelog/file.go:80` | the log itself (CWE-22) |
| `internal/agent/servicelog/file.go:85` | the older log beside it (CWE-22) |
| `internal/agent/servicelog/servicelog_test.go:44` | a file of this test (CWE-22) |
| `internal/agent/sessionobserve/objects_test.go:48` | the committed probe objects beside the test (CWE-22) |
| `internal/agent/sessionobserve/observer_linux.go:324` | /proc/<pid>/stat of a PID the kernel reported (CWE-22) |
| `internal/agent/sessionobserve/observer_linux.go:327` | /proc/<pid>/cgroup of a PID the kernel reported (CWE-22) |
| `internal/agent/sessionobserve/observer_linux_test.go:40` | the proof traffic's own output (CWE-22) |
| `internal/agent/sessionobserve/observer_linux_test.go:176` | the proof traffic's own output (CWE-22) |
| `internal/agent/sshdiscovery/sshdiscovery_bounds_unix_test.go:48` | test-owned FIFO fixture opened only to unblock a failed regression |
| `internal/agent/sshdiscovery/sshdiscovery_bounds_unix_test.go:59` | test fixture in an owned temp directory |
| `internal/agent/sshdiscovery/sshdtrust_test.go:21` | committed test fixture |
| `internal/agent/sshkrl/install.go:386` | read only the derived predecessor in the checked private rollback directory |
| `internal/agent/sshkrl/install.go:420` | syncs only the validated target or private rollback directory |
| `internal/agent/sshkrl/install_test.go:28` | test fixture path created under t.TempDir |
| `internal/agent/sshkrl/install_test.go:128` | test fixture path under t.TempDir |
| `internal/agent/sshkrl/install_unix_test.go:59` | committed test fixture |
| `internal/agent/sshkrl/revocations_test.go:110` | test-created path under t.TempDir |
| `internal/agent/sshtrust/sshd_live_test.go:49` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/sshtrust/sshd_live_test.go:99` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/sshtrust/sshd_live_test.go:149` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/sshtrust/sshd_live_test.go:279` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/agent/upgradeguard/consent_custody_test.go:31` | a file of this test (CWE-22) |
| `internal/agent/upgradeguard/consent_custody_test.go:41` | a file of this test (CWE-22) |
| `internal/agent/upgradeguard/files_unix.go:18` | fixed names under the upgrade folders; links are refused (CWE-22) |
| `internal/agent/upgradeguard/files_unix.go:33` | the parent of a file just written (CWE-22) |
| `internal/agent/upgradeguard/guard_test.go:60` | the test reads a file of its own temporary folder (CWE-22) |
| `internal/agentid/api/c0022_core_routes_test.go:25` | test reads this package's own source files (CWE-22) |
| `internal/agentid/delegation/minclass_floor.go:34` | fixed file name under the operator-configured signer floor directory (CWE-22) |
| `internal/agentid/delegation/reachtruststore.go:81` | signer-owned floor and validated key ID; open only to fsync the published directory |
| `internal/agentid/orchestrator/reachability_key.go:235` | configured control-plane key directory; open only to fsync the sealed-key publication |
| `internal/api/backpressure_errors_test.go:97` | reads this package's own sources in a test (CWE-22) |
| `internal/api/command_quoting_test.go:96` | a source file of this tree (CWE-22) |
| `internal/api/event_projector_test.go:21` | this package's own source files (CWE-22) |
| `internal/api/governing_ways_test.go:35` | this package's own sources |
| `internal/api/mcp_results_test.go:80` | this package's own source files (CWE-22) |
| `internal/api/paid_operations_test.go:31` | the package's own source (CWE-22) |
| `internal/api/public_route_abuse_guard_test.go:91` | reads this package's own sources in a test (CWE-22) |
| `internal/api/request_body_readers_test.go:114` | this repository's own sources |
| `internal/api/rogue_certificates_weak_key_test.go:18` | a fixed test fixture directory, named by the test itself (CWE-22) |
| `internal/api/sdk_spec_pinned_test.go:49` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/api/sealed_arguments_test.go:60` | this repository's own sources |
| `internal/api/vault_compat_contract_test.go:255` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/approvalauthority/authority.go:239` | the authority's own directory (CWE-22) |
| `internal/approvalauthority/authority.go:451` | the authority's own state directory (CWE-22) |
| `internal/approvalauthority/authority_test.go:294` | a file of this test (CWE-22) |
| `internal/approvalauthority/log.go:124` | the authority's own state directory (CWE-22) |
| `internal/approvalauthority/log.go:134` | the authority's own state directory (CWE-22) |
| `internal/approvalauthority/log.go:144` | the authority's own state directory (CWE-22) |
| `internal/approvalauthority/log.go:177` | the authority's own log files (CWE-22) |
| `internal/approvalauthority/log.go:212` | operator-named state directory (CWE-22) |
| `internal/approvalauthority/log.go:361` | the authority's own state directory (CWE-22) |
| `internal/approvalauthority/setup.go:46` | the operator's authority folder (CWE-22) |
| `internal/approvalauthority/setup.go:182` | operator-named directory (CWE-22) |
| `internal/approvalauthority/setup.go:206` | the certificate in the operator's authority folder (CWE-22) |
| `internal/auditarchive/reader.go:230` | rebuilt from the configured archive dir, tenant and boundary (CWE-22) |
| `internal/auditsink/discard_guard_test.go:44` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/backup/c0118_manifest_digest_test.go:22` | test reads its own tempdir path (CWE-22) |
| `internal/backup/encrypted_artifact.go:63` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_artifact.go:198` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_artifact.go:215` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_artifact.go:253` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_stream.go:60` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_stream.go:107` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_stream.go:151` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/encrypted_stream_test.go:37` | the test's own temp file (CWE-22) |
| `internal/backup/full_backup_stage_test.go:39` | test reads its own staged fixture path (CWE-22) |
| `internal/backup/full_manifest.go:101` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/full_manifest.go:253` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/full_manifest.go:294` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/full_manifest.go:303` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/backup/full_manifest_io_test.go:47` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/backup/full_manifest_io_test.go:54` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/backup/full_manifest_io_test.go:140` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/backup/manifest_test.go:32` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/backup/objectstore.go:133` | a file inside the operator's own backup set directory (CWE-22) |
| `internal/backup/objectstore.go:232` | a validated name inside the operator's new download directory (CWE-22) |
| `internal/backup/objectstore_test.go:111` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/backup/objectstore_test.go:128` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/ca/adcs/kerberos_lab_test.go:33` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/ca/capability_evidence_test.go:65` | fixed in-tree proof manifest |
| `internal/ca/external_error_redaction_test.go:62` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/ca/letsencrypt/dnspersist_pebble_test.go:44` | the runner's copy of Pebble's test root (CWE-22) |
| `internal/ca/letsencrypt/revoke_authorized_pebble_test.go:47` | the runner's copy of Pebble's test root (CWE-22) |
| `internal/ca/profilelint/profilelint_test.go:146` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/ca/shellca/shellca.go:104` | operator-configured shell-CA output path; the shell CA is an explicit operator integration (CWE-22) |
| `internal/ca/shellca/shellca_test.go:161` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/cbom/cyclonedx_supplement_test.go:108` | the package's own golden test fixture (CWE-22) |
| `internal/cbom/cyclonedx_test.go:104` | the package's own golden test fixture (CWE-22) |
| `internal/cbom/hostsource/defaults.go:65` | a fixed system package database, or a test's (CWE-22) |
| `internal/cbom/tlssource/tlssource_key_verdict_test.go:19` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/cli/access_agent.go:172` | the operator names their own attestation payload file (CWE-22) |
| `internal/cli/access_agent_test.go:129` | the file the test's own child wrote in the test's temp dir (CWE-22) |
| `internal/cli/access_aws_connect_test.go:29` | file was created by gatewayClientLine in this test's private temporary directory (CWE-22) |
| `internal/cli/access_aws_connect_test.go:52` | file was created by gatewayClientLine in this test's private temporary directory (CWE-22) |
| `internal/cli/access_connect.go:69` | the operator names their own ticket file (CWE-22) |
| `internal/cli/access_local_peer_linux.go:35` | one of two fixed /proc paths (CWE-22) |
| `internal/cli/access_review_verify.go:40` | operator-named local file (CWE-22) |
| `internal/cli/access_review_verify.go:44` | operator-named local file (CWE-22) |
| `internal/cli/access_tunnel_cap_cr037_test.go:44` | reads the kubeconfig created in this test's private temporary directory (CWE-22) |
| `internal/cli/access_tunnel_cap_cr037_test.go:48` | reads this test's fixed symlink target in its private temporary directory (CWE-22) |
| `internal/cli/agent_delegation_build.go:126` | operator-named input file (CWE-22) |
| `internal/cli/agent_delegation_verify.go:80` | operator-named input file (CWE-22) |
| `internal/cli/approval_memory.go:64` | the CLI's own file in the user's configuration folder (CWE-22) |
| `internal/cli/approval_requests_test.go:129` | the test's own folder (CWE-22) |
| `internal/cli/approval_requests_test.go:294` | the test's own temp directory (CWE-22) |
| `internal/cli/assurance_verify.go:41` | operator-named local file (CWE-22) |
| `internal/cli/assurance_verify.go:46` | operator-named local file (CWE-22) |
| `internal/cli/audit_verify.go:263` | path is the explicit read-only local artifact selected by this CLI command (CWE-22). |
| `internal/cli/ca_key_wrap.go:157` | operator-named local file (CWE-22) |
| `internal/cli/ca_key_wrap_test.go:120` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/cli/cbom_evidence_pair.go:191` | operator-selected application evidence archive (CWE-22) |
| `internal/cli/cbom_evidence_pair.go:256` | new operator-named evidence archive, exclusive creation (CWE-22) |
| `internal/cli/cbom_scan_test.go:78` | the test's own temp file (CWE-22) |
| `internal/cli/cbom_verify.go:171` | operator-named local file (CWE-22) |
| `internal/cli/cbom_verify_test.go:66` | a file this test wrote under t.TempDir (CWE-22) |
| `internal/cli/certificate_key_attestation.go:75` | operator-named local file (CWE-22) |
| `internal/cli/certificate_key_attestation.go:85` | operator-named local file (CWE-22) |
| `internal/cli/certificate_key_attestation.go:91` | operator-named local file (CWE-22) |
| `internal/cli/certificate_key_attestation_test.go:86` | test reads its own fixture under t.TempDir (CWE-22) |
| `internal/cli/certificate_new_request.go:118` | operator-selected output path, created exclusively and never followed to an existing file (CWE-22) |
| `internal/cli/certificate_new_request_test.go:28` | test reads its own file under t.TempDir (CWE-22) |
| `internal/cli/certificate_new_request_test.go:44` | test reads its own file under t.TempDir (CWE-22) |
| `internal/cli/certificate_new_request_test.go:57` | test reads its own file under t.TempDir (CWE-22) |
| `internal/cli/certificate_take_back.go:97` | operator-named local file (CWE-22) |
| `internal/cli/ci_templates_test.go:111` | test reads the repo's own shipped templates (CWE-22) |
| `internal/cli/ci_templates_test.go:161` | test reads the repo's own shipped template (CWE-22) |
| `internal/cli/cli.go:137` | the operator names their own token file (CWE-22) |
| `internal/cli/cli.go:700` | the operator explicitly names the public trust-bundle path (CWE-22) |
| `internal/cli/cli.go:1318` | operator-passed local file argument on their own command line (CWE-22) |
| `internal/cli/cli_test.go:2238` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/cli/doctor/doctor_test.go:98` | test reads its own tempdir receipt (CWE-22) |
| `internal/cli/doctor/probes_objectstore_test.go:50` | test reads its own tempdir receipt (CWE-22) |
| `internal/cli/evaluate/cmd.go:93` | operator-named token file (CWE-22) |
| `internal/cli/evaluate/cmd.go:156` | the operator names the public trust-bundle path (CWE-22) |
| `internal/cli/evaluate/cmd.go:223` | operator-named local file (CWE-22) |
| `internal/cli/evaluate/cmd.go:228` | operator-named local file (CWE-22) |
| `internal/cli/evidence_pack_verify_test.go:64` | the test's own temporary file (CWE-22) |
| `internal/cli/n0085_gitlab_token_test.go:15` | test reads the repo's own shipped template (CWE-22) |
| `internal/cli/ordered_rollout_verify.go:37` | operator-named local file (CWE-22) |
| `internal/cli/ordered_rollout_verify.go:42` | operator-named local file (CWE-22) |
| `internal/cli/pcas_kem_envelope.go:91` | operator-named local file (CWE-22) |
| `internal/cli/pcas_kem_envelope.go:154` | operator-named local file (CWE-22) |
| `internal/cli/pcas_kem_envelope.go:170` | operator-named local file (CWE-22) |
| `internal/cli/pcas_succession_approval.go:282` | operator-selected local public artifact (CWE-22) |
| `internal/cli/pcas_succession_approval.go:302` | operator-selected create-new output (CWE-22) |
| `internal/cli/pcas_succession_approval_test.go:46` | test reads the output path under t.TempDir |
| `internal/cli/pcas_succession_approval_test.go:69` | test reads the output path under t.TempDir |
| `internal/cli/pcas_succession_approval_test.go:122` | test reads the output path under t.TempDir |
| `internal/cli/pcas_succession_approval_test.go:138` | test reads the output path under t.TempDir |
| `internal/cli/report_verify.go:44` | operator-named local file (CWE-22) |
| `internal/cli/report_verify.go:49` | operator-named local file (CWE-22) |
| `internal/cli/report_verify.go:121` | operator-named local file (CWE-22) |
| `internal/cli/report_verify.go:126` | operator-named local file (CWE-22) |
| `internal/cli/report_verify_test.go:90` | the test's own temporary file (CWE-22) |
| `internal/cli/revocation_compare.go:151` | operator-named local file (CWE-22) |
| `internal/cli/revocation_compare.go:248` | operator-named local file (CWE-22) |
| `internal/cli/saved_answer_test.go:178` | the test's own temporary file (CWE-22) |
| `internal/cli/secret_scan_fixture_test.go:38` | reads the report this test just created in its owned temporary directory (CWE-22) |
| `internal/cli/secret_scan_hook_test_cmd.go:48` | the operator names their own secret file (CWE-22) |
| `internal/cli/secret_scan_hook_test_cmd.go:57` | the operator names their own payload file (CWE-22) |
| `internal/cli/ssh_krl_host_job.go:67` | fixed names in the folder that the operator names (CWE-22, CWE-276) |
| `internal/cli/ssh_krl_host_job_test.go:87` | test-only path under t.TempDir (CWE-22) |
| `internal/cli/ssh_krl_host_job_test.go:102` | the test's own temporary file, read back for comparison (CWE-22) |
| `internal/cli/switching_import.go:47` | the operator names the export file to read (CWE-22 not applicable) |
| `internal/cli/transition_csr.go:21` | operator chooses their local CSR path (CWE-22) |
| `internal/cli/transition_csr_test.go:23` | test reads its own generated public request (CWE-22) |
| `internal/cloudauth/aws_credential_chain.go:164` | operator- or platform-configured projected token path (CWE-22) |
| `internal/cloudauth/aws_credential_chain.go:223` | platform-configured Pod Identity token path (CWE-22) |
| `internal/cloudauth/azure_token_source.go:83` | operator-configured projected token path (CWE-22) |
| `internal/cloudauth/cloudauth.go:402` | operator-configured projected token path (CWE-22) |
| `internal/cloudauth/gcp_token_source.go:115` | operator-configured projected token path (CWE-22) |
| `internal/cloudhttp/adoption_guard_test.go:94` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/config/config.go:4544` | the config loader reading the operator's own config file (CWE-22) |
| `internal/config/config.go:6199` | operator-configured local file path from deployment config (CWE-22) |
| `internal/config/config.go:6218` | operator-configured local file path from deployment config (CWE-22) |
| `internal/config/config_fields.go:35` | the operator's own config file (CWE-22) |
| `internal/config/known_env_names_test.go:47` | a file of this repository (CWE-22) |
| `internal/config/misspelled_env.go:73` | the operator's own config file (CWE-22) |
| `internal/config/misspelled_env_test.go:54` | a file of this repository (CWE-22) |
| `internal/config/object_store.go:165` | the operator's own config file (CWE-22) |
| `internal/connector/confined_file_test.go:64` | the test's own tempdir (CWE-22) |
| `internal/connector/device_proof_census_test.go:47` | fixed in-tree path derived from the census (CWE-22) |
| `internal/connector/file_access_linux_test.go:136` | the test reads files it made under t.TempDir (CWE-22) |
| `internal/connector/file_set_test.go:28` | the test's own files (CWE-22) |
| `internal/connector/linked_folder_test.go:59` | a file of this test (CWE-22) |
| `internal/connector/linked_folder_test.go:60` | a file of this test (CWE-22) |
| `internal/connector/linked_folders.go:38` | a fixed name inside the agent's own state folder (CWE-22) |
| `internal/connector/linked_folders.go:77` | the agent's own state folder (CWE-22) |
| `internal/connector/localops_sync_other.go:10` | path is the parent of an operator-approved local connector target (CWE-22) |
| `internal/connector/staged_leftovers_test.go:62` | the test's own tempdir (CWE-22) |
| `internal/connector/stock_proxy_test.go:46` | the test's own directory (CWE-22) |
| `internal/connector/wasm/host/gen/main.go:37` | a developer tool reading the module the make target just built (CWE-22). |
| `internal/connector/wasm/host/host_test.go:54` | the file this test just built (CWE-22). |
| `internal/connector/wasm/host/host_test.go:302` | this repository's own connector sources (CWE-22). |
| `internal/crypto/acmekey/production_guard_test.go:44` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/crypto/eventauth/eventauth_test.go:21` | test-owned protected key path (CWE-22) |
| `internal/crypto/eventauth/eventauth_test.go:32` | same test-owned key path (CWE-22) |
| `internal/crypto/fsatomic/syncdir_other.go:10` | the caller's own state directory (CWE-22) |
| `internal/crypto/jks/jceks_test.go:27` | the test reads its own fixture (CWE-22) |
| `internal/crypto/jose/jsf_test.go:133` | the repository's own fixture (CWE-22) |
| `internal/crypto/jose/jsf_test.go:283` | the repository's own fixture (CWE-22) |
| `internal/crypto/jose/jsf_test.go:287` | the repository's own fixture (CWE-22) |
| `internal/crypto/kerberos/client_test.go:87` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/crypto/kerberos/lab_kdc_test.go:30` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/crypto/keybackup/kit.go:177` | fixed filename in the command's newly created private directory (CWE-22) |
| `internal/crypto/mtls/agent.go:292` | operator-configured certificate path from deployment config (CWE-22) |
| `internal/crypto/mtls/agent.go:414` | operator-configured certificate/key path from deployment config (CWE-22) |
| `internal/crypto/mtls/agent.go:442` | operator-configured certificate/key path from deployment config (CWE-22) |
| `internal/crypto/mtls/c0539_identity_key_unix_test.go:49` | the test's own temp directory (CWE-22) |
| `internal/crypto/mtls/renewed_ca_test.go:97` | test-owned path (CWE-22) |
| `internal/crypto/mtls/server.go:241` | beside the operator-selected internal TLS state file (CWE-22) |
| `internal/crypto/mtls/server.go:425` | operator-selected public certificate path, validated as a regular file (CWE-22) |
| `internal/crypto/mtls/server.go:527` | operator-selected internal TLS state path, validated as a private regular file (CWE-22) |
| `internal/crypto/mtls/server.go:576` | operator-configured certificate/key path from deployment config (CWE-22) |
| `internal/crypto/mtls/server_test.go:37` | test-owned path under t.TempDir (CWE-22) |
| `internal/crypto/mtls/server_test.go:65` | test-owned path under t.TempDir (CWE-22) |
| `internal/crypto/mtls/server_test.go:93` | test-owned path under t.TempDir (CWE-22) |
| `internal/crypto/mtls/server_test.go:97` | test-owned path under t.TempDir (CWE-22) |
| `internal/crypto/mtls/signer.go:109` | operator-configured peer CA trust anchor path from the signer's own config (CWE-22) |
| `internal/crypto/mtls/signer_test.go:47` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/crypto/mtls/syncdir_other.go:10` | parent of a validated internal TLS state path (CWE-22) |
| `internal/crypto/offline_intermediate_runbook_test.go:57` | a file that the test made in its own folder (CWE-22) |
| `internal/crypto/offline_intermediate_runbook_test.go:68` | a file that the test made in its own folder (CWE-22) |
| `internal/crypto/parserfuzz_audit_test.go:275` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/crypto/pfx/alias_test.go:139` | reads the stock JDK output inside this test's private temporary directory (CWE-22). |
| `internal/crypto/pfx/certonly_test.go:259` | the test's own file (CWE-22) |
| `internal/crypto/pfx/pfx_test.go:43` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/crypto/pfx/pfx_test.go:44` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/crypto/possession_openssl_test.go:39` | the test's own temporary file (CWE-22) |
| `internal/crypto/possession_openssl_test.go:81` | the test's own temporary file (CWE-22) |
| `internal/crypto/possession_openssl_test.go:85` | the test's own temporary file (CWE-22) |
| `internal/crypto/possession_test.go:114` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/crypto/rdp/clipboard_native_test.go:100` | test-owned unique filename beneath fixed lab account home (CWE-22) |
| `internal/crypto/rdp/clipboard_native_test.go:128` | test-owned unique filename (CWE-22) |
| `internal/crypto/rdp/desktop_test.go:85` | exact child PID created by this test, fixed proc metadata file (CWE-22) |
| `internal/crypto/rdp/desktop_test.go:92` | exact child PID created by this test, fixed proc metadata file (CWE-22) |
| `internal/crypto/rdp/desktop_test.go:99` | exact child PID created by this test, fixed proc metadata file (CWE-22) |
| `internal/crypto/rdp/desktop_test.go:138` | test-owned unique filename beneath fixed lab account home (CWE-22) |
| `internal/crypto/rdp/process_linux.go:83` | operator-installed helper; absolute regular protected executable, executed by this open FD (CWE-22) |
| `internal/crypto/samltest/material_test.go:57` | test-owned temporary identity file |
| `internal/crypto/secretfile/protected_exact.go:30` | operator-configured secret path; parent/file custody and opened identity checked below (CWE-22) |
| `internal/crypto/secretfile/secretfile.go:38` | operator-configured local secret path; parents and file mode validated above (CWE-22) |
| `internal/crypto/secretfile/secretfile.go:83` | operator-configured local secret path; O_EXCL + 0600, parents validated above (CWE-22) |
| `internal/crypto/sshkeys/certificate_test.go:20` | committed test fixture |
| `internal/crypto/trust/systemroots.go:99` | audit input: a path resolved inside an exported image filesystem (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:114` | fixed public receipt under the exact test-owned protected native task work directory (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:187` | same bounded regular lab executable, read only to compare the independently recorded compiler-output digest (CWE-22) |
| `internal/crypto/windependents/services_native_windows_test.go:282` | os.Executable identifies this native test binary; copied code is public, no caller path (CWE-22) |
| `internal/crypto/windependents/services_native_windows_test.go:288` | fixed filename in the exclusively created native protected test directory, O_EXCL refuses substitution (CWE-22) |
| `internal/crypto/windependents/tasks_native_windows_test.go:55` | fixed public nonce under the exact native ProgramData fixture path with validated random suffix; no credential file (CWE-22) |
| `internal/crypto/windependents/tasks_native_windows_test.go:127` | fixed bounded public receipt inside the exclusively created native protected fixture directory, exact path revalidated (CWE-22) |
| `internal/discovery/cloudsecret/generic_entropy_test.go:133` | repository source files under test (CWE-22) |
| `internal/discovery/ctmonitor/ctmonitor_posture_test.go:20` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/discovery/netscan/chain_observation_test.go:24` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/discovery/netscan/chain_observation_test.go:53` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/dynsecret/active_directory_signin_lab_test.go:39` | the lab runner's own CA file (CWE-22) |
| `internal/dynsecret/active_directory_signin_lab_test.go:43` | the lab runner's own protected password file (CWE-22) |
| `internal/dynsecret/cr596_password_logging_test.go:151` | fixed log filename inside this test's exclusively created temporary directory (CWE-22) |
| `internal/dynsecret/ldap_dynamic_lab_test.go:33` | the lab runner's own protected password file (CWE-22) |
| `internal/dynsecret/providers_real_test.go:304` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/enterpriseoid/enterpriseoid_test.go:48` | walks this repository's own source |
| `internal/estate/bundle_agreement_test.go:65` | this repository's own sources |
| `internal/eventprotect/verification_keys_file.go:52` | Operator-pinned absolute public trust path is canonicalized outside managed restore roots; only a bounded regular file is read. |
| `internal/events/protect_schema005_guard_test.go:138` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/events/protect_schema005_guard_test.go:157` | fixed repository source anchor, not caller input (CWE-22) |
| `internal/events/store_dir_lock.go:44` | the operator-configured store directory plus a fixed name. |
| `internal/featureparity/catalog.go:96` | fixed repo-relative catalog path read by tools and tests (CWE-22) |
| `internal/featureparity/feature_facet_coverage_test.go:117` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/featureparity/feature_facet_coverage_test.go:121` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/featureparity/feature_facet_coverage_test.go:159` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/featureparity/mcp_rest_coverage.go:57` | fixed repo-relative catalog path read by tools and tests (CWE-22) |
| `internal/firstrun/linkfile.go:99` | operator-configured setup link path (CWE-22) |
| `internal/keyposture/keyposture_test.go:14` | a fixed test fixture directory, named by the test itself (CWE-22) |
| `internal/kmip/pykmip_client_test.go:107` | test-generated TLS material in the test's temp dir (CWE-22) |
| `internal/kmip/pykmip_tenants_test.go:57` | test-generated TLS material in the test's temp dir (CWE-22) |
| `internal/kmip/tenant_router_test.go:255` | test-generated TLS material in the test's temp dir (CWE-22) |
| `internal/kms/tpm/swtpm_host_key_provider_test.go:226` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_nginx_reexec_test.go:147` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_nginx_reexec_test.go:208` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:65` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:116` | the test's own temp file (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:147` | our own test startup log (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:260` | the container's apache2 log (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:303` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:311` | the test's own temp directory (CWE-22) |
| `internal/kms/tpm/swtpm_services_l2_test.go:318` | the test's own temp directory (CWE-22) |
| `internal/license/license.go:448` | operator-supplied license file path (CWE-22) |
| `internal/memlimit/memlimit.go:38` | a fixed kernel file below the file system root (CWE-22) |
| `internal/memlimit/memlimit.go:59` | below the kernel's control-group file system (CWE-22) |
| `internal/notify/email/smtp_plain_wipe_test.go:131` | this package's own source files (CWE-22) |
| `internal/notify/response_buffer_guard_test.go:37` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/objectstore/config.go:38` | operator-configured CA bundle path (CWE-22) |
| `internal/perf/host_pressure.go:40` | a fixed file of the proc file system, or a test's copy (CWE-22) |
| `internal/perf/host_pressure.go:70` | a fixed file of the proc file system, or a test's copy (CWE-22) |
| `internal/perf/smoke.go:181` | perf harness reading its own artifact path (CWE-22) |
| `internal/pluginhost/containment_test.go:122` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/pluginhost/highwater.go:47` | the operator's own record (CWE-22) |
| `internal/pluginhost/load_without_effects_test.go:36` | owned canary under t.TempDir (CWE-22). |
| `internal/pluginhost/provenance_start_test.go:96` | owned canary under t.TempDir (CWE-22). |
| `internal/pluginhost/raw_api_boundary_test.go:30` | fixed repository checksum manifest, no external path input (CWE-22). |
| `internal/pluginhost/raw_architecture_test.go:72` | enumerated Go source in this package only (CWE-22). |
| `internal/pluginhost/reference_plugin_test.go:55` | fixed in-repo reference plugin path (CWE-22) |
| `internal/pluginhost/reference_plugin_test.go:135` | test reads the path it granted (CWE-22) |
| `internal/pluginhost/sandbox_test.go:95` | test reads the fixture path it just granted (CWE-22) |
| `internal/pluginhost/sandbox_test.go:171` | test reads the fixture it created (CWE-22) |
| `internal/pqc/prepared_leaf_openssl_test.go:58` | fixed server.log filename in this test's private TempDir; no user path. |
| `internal/protocols/acme/certbot_client_test.go:178` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/acme/certbot_client_test.go:253` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/acme/certbot_client_test.go:303` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/acme/certbot_client_test.go:308` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/acme/certbot_client_test.go:333` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/acme/certbot_client_test.go:352` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/mldsa_csr_test.go:138` | test reads its own tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:80` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:133` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:172` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:178` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:200` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/est/differential_test.go:107` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:180` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:200` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:205` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:233` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/spiffe/private_socket_test.go:102` | exact test-created file, checked after refusal |
| `internal/protocols/ssh/krl_binary_test.go:335` | test-owned file under t.TempDir |
| `internal/protocols/ssh/krl_signed_test.go:163` | the test's own temp file (CWE-22) |
| `internal/reconcile/awskmssource.go:343` | operator-configured credential file path (CWE-22) |
| `internal/reconcile/casource.go:61` | operator-configured CA certificate bundle path (CWE-22) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:283` | a certificate this test copied out of its own container (CWE-22) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:409` | the test's own copied config (CWE-22) |
| `internal/reconcile/gcpkmssource.go:353` | operator-configured credential file path (CWE-22) |
| `internal/reconcile/kmipsource_pykmip_test.go:63` | test-generated TLS material in the test's temp dir (CWE-22) |
| `internal/reconcile/stepcasource.go:176` | operator-configured step-ca database DSN file (CWE-22) |
| `internal/reconcile/vaultsource.go:419` | operator-configured token file from the reviewed config (CWE-22) |
| `internal/reportarchive/archive.go:250` | fixed reports path under operator archive root; both path IDs and digest are validated UUID/SHA-256 components. |
| `internal/reportarchive/archive.go:269` | directory is constructed under the operator archive root and checked as a private real directory. |
| `internal/safefile/regular.go:163` | destination under the caller's private staging directory (CWE-22) |
| `internal/safefile/regular.go:194` | agent-owned path; the opened descriptor is regular/size checked before reading |
| `internal/safefile/regular.go:211` | agent-owned path; the opened descriptor is regular-file checked before any read (CWE-22, CWE-367) |
| `internal/scancollect/scancollect.go:271` | a path inside the collection directory, checked by w.path (CWE-22) |
| `internal/scancollect/scancollect_test.go:27` | the test's own temp directory (CWE-22) |
| `internal/secretscan/gitleaks.go:475` | the report file this process asked gitleaks to write in its own tempdir (CWE-22) |
| `internal/secretscan/gitleaks_options_test.go:220` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/secretscan/gitleaks_rule_ids_native_test.go:24` | report path created by this test (CWE-22) |
| `internal/secretscan/installer_retry_test.go:107` | the test's own temporary file (CWE-22) |
| `internal/secretscan/installer_retry_test.go:203` | the test's own temporary file (CWE-22) |
| `internal/secretscan/installer_retry_test.go:215` | the test's own temporary file (CWE-22) |
| `internal/secretscan/locate.go:285` | a file inside the operator's reviewed artifact path, checked by exportFile (CWE-22) |
| `internal/secretscan/locate_test.go:14` | test fixture under t.TempDir (CWE-22) |
| `internal/secretscan/repository_config_admission_test.go:58` | reads the config created by this test |
| `internal/secretscan/repository_credential_test.go:148` | the test's own clone (CWE-22) |
| `internal/secretscan/repository_credential_test.go:151` | the test's own clone (CWE-22) |
| `internal/secretscan/secretscan_test.go:125` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/secretscan/thirdparty.go:222` | file inside the private directory this process just created (CWE-22) |
| `internal/secretscan/thirdparty_m0055_test.go:61` | test-owned temp path |
| `internal/secretscan/thirdparty_signature_test.go:52` | test-owned temp path |
| `internal/secretscan/trstctl_rules_test.go:140` | the report this test asked gitleaks to write (CWE-22) |
| `internal/secretscan/validity/validity.go:258` | confined to the scan's own temporary tree above (CWE-22) |
| `internal/server/acme_dns01_propagation_stock_test.go:163` | Pebble's own test root, copied from its image (CWE-22) |
| `internal/server/agent_expired_served_test.go:75` | test-owned directory (CWE-22) |
| `internal/server/agent_roles_served_test.go:544` | path is a t.TempDir fixture (CWE-22). |
| `internal/server/agent_roles_served_test.go:548` | path is a t.TempDir fixture (CWE-22). |
| `internal/server/agent_workload_api_darwin_path_test.go:51` | test reads the binary it just built (CWE-22) |
| `internal/server/agentchannel.go:179` | operator-configured agent CA certificate path from this server's own config (CWE-22) |
| `internal/server/agid_auto_trust_test.go:72` | test fixture path in a private temp directory (CWE-22) |
| `internal/server/agid_auto_trust_test.go:170` | test fixture path in a private temp directory (CWE-22) |
| `internal/server/audit_archive_download_served_test.go:204` | the test's own archive (CWE-22) |
| `internal/server/audit_feed_index_template_lab_test.go:50` | the repository's own shipped content (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:35` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:107` | the runner's mounted rsyslog output (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:161` | the runner's mounted rsyslog output (CWE-22) |
| `internal/server/audit_feed_relp_lab_test.go:29` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_relp_lab_test.go:73` | the runner's lab output file (CWE-22) |
| `internal/server/audit_feed_rsyslog_content_lab_test.go:28` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_rsyslog_content_lab_test.go:72` | the runner's lab output file (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:29` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:33` | the runner's lab client certificate and key (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:82` | the runner's lab output file (CWE-22) |
| `internal/server/backup.go:259` | operator-configured public trust anchor path (CWE-22) |
| `internal/server/backup.go:813` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/server/backup.go:1276` | a fixed name inside the private restore stage that this call made (CWE-22) |
| `internal/server/backup.go:2133` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/server/backup_reports.go:165` | the restore's own staging tree (CWE-22) |
| `internal/server/backup_reports.go:181` | the restore's own staging tree; names validated above (CWE-22) |
| `internal/server/backup_reports_test.go:144` | test file is enumerated from its owned backup directory |
| `internal/server/backup_signerless.go:123` | operator-configured path the restore has just written (CWE-22) |
| `internal/server/backup_spine_stage_test.go:43` | test reads its private stage fixture |
| `internal/server/backup_spine_stage_test.go:78` | test reads its private stage fixture |
| `internal/server/backup_split_layout_test.go:82` | the test's own folder (CWE-22) |
| `internal/server/backup_split_layout_test.go:287` | the test's own folder (CWE-22) |
| `internal/server/backup_stream_served_test.go:41` | the test's own backup set in its temporary folder (CWE-22) |
| `internal/server/backup_stream_served_test.go:77` | the test's own backup set (CWE-22) |
| `internal/server/backup_test.go:389` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/backup_test.go:464` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/backup_test.go:605` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/backup_test.go:1083` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/server/breakglass.go:196` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/breakglass_material_test.go:67` | test-owned public kit under t.TempDir (CWE-22) |
| `internal/server/breakglass_material_test.go:224` | test-owned public kit under t.TempDir (CWE-22) |
| `internal/server/bundled_pg.go:318` | fixed files in the owned private socket directory (CWE-22) |
| `internal/server/bundled_pg_dependency_test.go:32` | fixed repository source path (CWE-22) |
| `internal/server/bundled_pg_dependency_test.go:46` | fixed repository source path (CWE-22) |
| `internal/server/bundled_pg_stop_test.go:74` | the pid file of the scratch data directory this test created (CWE-22) |
| `internal/server/bundled_pg_stop_test.go:166` | the pid file of the scratch data directory this test created (CWE-22) |
| `internal/server/ca_custody_test.go:92` | test-owned path verifies upgrade custody |
| `internal/server/ca_custody_test.go:96` | test-owned path verifies public mirror |
| `internal/server/ca_custody_test.go:227` | test-owned path under t.TempDir verifies fail-closed preservation (CWE-22) |
| `internal/server/ca_custody_test.go:262` | test-owned path under t.TempDir captures the planted mismatch (CWE-22) |
| `internal/server/ca_custody_test.go:270` | same test-owned path proves the mismatch was not overwritten (CWE-22) |
| `internal/server/cbom_cyclonedx_served_test.go:243` | the repository's own fixture path (CWE-22) |
| `internal/server/cmdb_readonly_test.go:126` | test reads repo source files it names itself (CWE-22) |
| `internal/server/code_signing_config.go:134` | operator-configured certificate chain path (CWE-22) |
| `internal/server/codesign_first_call_served_test.go:144` | a source file of this package (CWE-22) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:69` | the lab runner's build output (CWE-22) |
| `internal/server/cr260_mysql_sessions_served_test.go:35` | test-owned CA file path returned by the pinned MySQL fixture (CWE-22) |
| `internal/server/cr261_retirement_sessions_test.go:94` | CA is the test-owned file from startPAMPostgres (CWE-22) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:50` | the lab runner's build output (CWE-22) |
| `internal/server/discovery_key_posture_test.go:18` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/server/distrust_removal_served_test.go:34` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/server/distrust_removal_served_test.go:38` | a fixed test fixture, named by the test itself (CWE-22) |
| `internal/server/distrust_removal_served_test.go:184` | the test's own temporary file (CWE-22) |
| `internal/server/dod_connector_runtime_test.go:80` | parent-created public CA fixture (CWE-22) |
| `internal/server/dynamic_secret_failure_epoch_guard_test.go:22` | closed sibling-source fixture list. |
| `internal/server/embedded_client_served_test.go:96` | the test's own tempdir (CWE-22) |
| `internal/server/embedded_client_served_test.go:115` | the test's own tempdir (CWE-22) |
| `internal/server/embedded_client_served_test.go:123` | the test's own tempdir (CWE-22) |
| `internal/server/embedded_client_served_test.go:130` | the test's own tempdir (CWE-22) |
| `internal/server/erased_person_everywhere_served_test.go:148` | the test's own temporary files (CWE-22, CWE-367) |
| `internal/server/est_mtls_reenroll_served_test.go:178` | test reads its own tempdir path (CWE-22) |
| `internal/server/event_protection_backup_missing_custody_test.go:23` | exact artifact in this test's owned fixture (CWE-22) |
| `internal/server/event_protection_backup_missing_custody_test.go:33` | exact artifact in this test's owned fixture (CWE-22) |
| `internal/server/event_protection_backup_missing_custody_test.go:49` | exact original artifact in this test's owned fixture (CWE-22) |
| `internal/server/event_protection_done_when_test.go:117` | the test's own backup artifact (CWE-22) |
| `internal/server/event_protection_postgres_backup_served_test.go:35` | exact artifact in this test's owned backup directory (CWE-22) |
| `internal/server/external_poller_boundary_test.go:16` | name comes only from the closed literal source-file list above (CWE-22) |
| `internal/server/first_run_binaries_test.go:131` | the lab's own certificate file (CWE-22) |
| `internal/server/first_run_served_test.go:624` | the test opens the archive it just created (CWE-22) |
| `internal/server/host_agent_remote_served_test.go:168` | parent-created test fixture path (CWE-22) |
| `internal/server/host_agent_remote_served_test.go:225` | parent-created public fixture (CWE-22) |
| `internal/server/host_agent_remote_served_test.go:434` | test reads its own remote-host fixture (CWE-22) |
| `internal/server/host_agent_remote_served_test.go:855` | test-owned target fixture (CWE-22) |
| `internal/server/host_keystore_credentials_served_test.go:117` | fixed filename inside this test's private TempDir (CWE-22). |
| `internal/server/host_keystore_credentials_served_test.go:166` | fixed filename inside this test's private TempDir (CWE-22). |
| `internal/server/host_renewal_heal_served_test.go:394` | the test's own temporary files (CWE-22, CWE-367) |
| `internal/server/idempotency_protection_wiring_test.go:61` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/keyless_projector_test.go:90` | a source file of this repository (CWE-22) |
| `internal/server/kmip_client_registration_served_test.go:232` | test-generated TLS material in the test's temp dir (CWE-22) |
| `internal/server/lab_openldap_test.go:71` | the test's own temp file (CWE-22) |
| `internal/server/m0055_private_copy_served_test.go:49` | test reads its own tempdir path (CWE-22) |
| `internal/server/m0055_third_party_swap_served_test.go:47` | test reads its own tempdir path (CWE-22) |
| `internal/server/machine_session_self_end_served_test.go:207` | the test's own temp file (CWE-22) |
| `internal/server/mcp_authorization_keycloak_test.go:155` | the test's own TempDir audit log (CWE-22) |
| `internal/server/oidc_provider.go:53` | the operator's configured key file (CWE-22) |
| `internal/server/oidc_provider.go:271` | the operator's configured CA file (CWE-22) |
| `internal/server/outbound_credential_env_census_test.go:291` | the census reads this package's own source files by glob (CWE-22) |
| `internal/server/outbound_credential_scope_census_test.go:40` | the census reads this package's own source files by glob (CWE-22) |
| `internal/server/own_ca_test.go:59` | test-owned path under t.TempDir (CWE-22) |
| `internal/server/pam_agent_launcher_served_test.go:193` | what the launched agent wrote in the test's temp dir (CWE-22) |
| `internal/server/pam_agent_launcher_served_test.go:197` | what the launched agent wrote in the test's temp dir (CWE-22) |
| `internal/server/pam_database_gateway_served_test.go:239` | CA path from this test's disposable PostgreSQL fixture (CWE-22) |
| `internal/server/pam_desktop_served_test.go:187` | one of two fixed owned native fixture credential paths, selected by the test (CWE-22) |
| `internal/server/pam_desktop_served_test.go:460` | unique owned task file under fixed lab account home (CWE-22) |
| `internal/server/pam_desktop_served_test.go:465` | unique owned task file under fixed lab account home (CWE-22) |
| `internal/server/pam_gateway_aws_served_test.go:43` | the CLI's own private tunnel credentials file named in its output (CWE-22) |
| `internal/server/pam_gateway_clickhouse_served_test.go:94` | the CLI's own private tunnel header file named in its output (CWE-22) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:47` | test reads the cluster CA its runner wrote (CWE-22) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:162` | the kubeconfig the CLI wrote for this test (CWE-22) |
| `internal/server/pam_gateway_private_ca_served_test.go:84` | the fixture's own data directory (CWE-22) |
| `internal/server/pam_gateway_served_test.go:243` | the test's own temporary files (CWE-22) |
| `internal/server/pam_gateway_ssh_served_test.go:283` | the test's own temporary files (CWE-22) |
| `internal/server/pam_served_test.go:829` | test fixture's own administrator DSN file (CWE-22) |
| `internal/server/pam_served_test.go:1034` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/plugins.go:245` | operator-configured plugin dir; WASM and signature are verified after the read (CWE-22) |
| `internal/server/plugins.go:249` | operator-configured plugin dir; WASM and signature are verified after the read (CWE-22) |
| `internal/server/plugins.go:255` | operator-configured plugin dir; the signature names this version (CWE-22) |
| `internal/server/pqc_pilot_refusal_served_test.go:187` | the lab's own temporary certificate (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:87` | Docker wrote this ID inside the test's temporary directory (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:100` | the lab runner's build output (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:115` | the repository's own fixture (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:135` | the repository's own fixture (CWE-22) |
| `internal/server/protect_correct102_guard_test.go:122` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/server/protocol_mounts.go:1018` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/protocol_mounts.go:1118` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/protocol_ra.go:428` | sibling of the operator-configured RA key file (CWE-22) |
| `internal/server/protocol_ra.go:584` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/protocols_served_spiffe_ssh_test.go:615` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:240` | test reads its own tempdir fixture (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:244` | test reads its own tempdir fixture (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:338` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:630` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:643` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:777` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:783` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_tsa_test.go:53` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_tsa_test.go:196` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_tsa_test.go:201` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `internal/server/rekor.go:80` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/response_buffer_guard_test.go:63` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/restore_consistency.go:76` | the restored backup set's own event log, under the isolated target (CWE-22) |
| `internal/server/restore_consistency.go:123` | the restored issuing CA certificate under the isolated target (CWE-22) |
| `internal/server/run.go:950` | operator-configured public recovery kit (CWE-22) |
| `internal/server/run.go:1672` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/run.go:1865` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/run.go:2506` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/run_connectors_test.go:100` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/runtime_worker_census_test.go:65` | test reads its own package directory (CWE-22) |
| `internal/server/s7_l1_verify_served_test.go:31` | test reads its own fixture path |
| `internal/server/scan_annotation_served_test.go:81` | collected test fixture under t.TempDir (CWE-22) |
| `internal/server/sdk_registry_install_served_test.go:330` | the test reads what it downloaded under its own temp dir (CWE-22) |
| `internal/server/sdk_registry_install_served_test.go:348` | the test reads what it installed under its own temp dir (CWE-22) |
| `internal/server/sdk_registry_install_served_test.go:352` | the test reads what it installed under its own temp dir (CWE-22) |
| `internal/server/secret_csi_restart_served_test.go:145` | the test's own temp file (CWE-22) |
| `internal/server/secret_csi_restart_served_test.go:155` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:88` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:111` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:141` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:157` | fixture CA from the test-owned database (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:200` | the renderer's private temporary file (CWE-22) |
| `internal/server/secret_render_lease_renew_served_test.go:208` | the renderer's private state (CWE-22) |
| `internal/server/secret_render_lease_reuse_served_test.go:68` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_lease_reuse_served_test.go:87` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_login_served_test.go:70` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_served_test.go:69` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_render_served_test.go:324` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_served_test.go:370` | the test's own temp file (CWE-22) |
| `internal/server/secret_render_served_test.go:382` | the test's own temp file (CWE-22) |
| `internal/server/secret_repository_private_clone_served_test.go:101` | the server's own temporary clone (CWE-22) |
| `internal/server/secret_scan_hooks_gitlab_bitbucket_served_test.go:42` | the server's own temporary clone (CWE-22) |
| `internal/server/secret_third_party_scan_signature_served_test.go:35` | test reads its own tempdir path (CWE-22) |
| `internal/server/secret_validity_providers_served_test.go:51` | test fixture under t.TempDir (CWE-22) |
| `internal/server/serve.go:97` | operator-configured path of a public certificate (CWE-22) |
| `internal/server/serve_test.go:80` | test-owned path under t.TempDir (CWE-22) |
| `internal/server/serve_test.go:81` | test-owned path under t.TempDir (CWE-22) |
| `internal/server/serve_test.go:125` | test-owned path under t.TempDir (CWE-22) |
| `internal/server/server.go:2138` | operator-configured key file path (CWE-22) |
| `internal/server/server.go:3835` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/server.go:3913` | same operator-configured directory as the target certificate (CWE-22) |
| `internal/server/signer_authorization_test.go:170` | test-owned temp path (CWE-22) |
| `internal/server/soar_playbooks_served_test.go:62` | the repository's own SOAR pack (CWE-22) |
| `internal/server/soar_playbooks_served_test.go:72` | a playbook the repository's own pack names (CWE-22) |
| `internal/server/spiffe_ca.go:39` | path derives from operator CA file and canonical tenant UUID |
| `internal/server/ssh_krl_adoption_served_test.go:39` | test-owned KRL path under t.TempDir |
| `internal/server/ssh_krl_reset.go:372` | operator-configured path, read-only public keys |
| `internal/server/startup_custody.go:84` | a fixed name in folders that the operator configured (CWE-22) |
| `internal/server/system_connections.go:93` | operator-configured path of a public certificate (CWE-22) |
| `internal/server/tenant_approval_command_test.go:46` | test tempdir path (CWE-22) |
| `internal/server/tenant_approval_pinned.go:29` | operator-configured signer directory, tenant id is a canonical UUID (CWE-22) |
| `internal/server/tenant_key_domain_kms_served_test.go:164` | the fixture adapter's log in the test tempdir (CWE-22) |
| `internal/server/tsa_certificates_served_test.go:91` | the test's own temp file (CWE-22) |
| `internal/server/upgrade_preflight_json_test.go:48` | the package's own golden file (CWE-22) |
| `internal/server/validation_dns_stock_test.go:223` | Pebble's own test root, copied from its image (CWE-22) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:156` | test reads the cluster CA its runner wrote (CWE-22) |
| `internal/signing/ceremony_test.go:129` | the test's own temporary journal directory (CWE-22) |
| `internal/signing/design_test.go:32` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/signing/design_test.go:142` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/signing/gated_destruction_journal.go:259` | exact signer-owned journal path. |
| `internal/signing/hardening_contract_test.go:55` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/signing/keystore.go:679` | path joins a sanitized handle to the signer-owned 0700 keystore (CWE-22). |
| `internal/signing/keystore_test.go:139` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/signing/keystore_test.go:229` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/signing/legacy_migration.go:43` | signer operator supplies the one legacy migration path |
| `internal/signing/managedkeys.go:449` | the signer's own journal directory from its config (CWE-22) |
| `internal/signing/managedkeys.go:955` | the signer's own keystore/journal directory from its config (CWE-22) |
| `internal/signing/managedkeys.go:1098` | the signer's own keystore/journal directory from its config (CWE-22) |
| `internal/signing/managedkeys_c0218_test.go:22` | the path is inside the test's own temporary directory (CWE-22) |
| `internal/signing/managedkeys_lock_unix.go:42` | fixed lock name under the operator-selected signer keystore (CWE-22) |
| `internal/signing/managedkeys_ownership_test.go:79` | test reads the exact journal file beneath its own TempDir (CWE-22) |
| `internal/signing/managedkeys_rejected_test.go:50` | test reads its own private journal fixture (CWE-22) |
| `internal/signing/managedkeys_tenant_limit_test.go:168` | test reads the exact journal file beneath its own TempDir (CWE-22) |
| `internal/signing/managedkeys_test.go:577` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/signing/offline_breakglass.go:293` | path is the signer-owned offline vault journal or kit (CWE-22) |
| `internal/signing/offline_lock_unix.go:14` | fixed lock name under dedicated operator-selected offline vault (CWE-22) |
| `internal/signing/revocation.go:113` | path passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/rewrap_binary_test.go:77` | the test's own temp key store (CWE-22) |
| `internal/signing/rewrap_binary_test.go:185` | the test's own temp key store (CWE-22) |
| `internal/signing/rewrap_test.go:102` | the test's own temp key store (CWE-22) |
| `internal/signing/tenant_approval.go:72` | operator-configured signer-local directory (CWE-22) |
| `internal/signing/tenant_receipt.go:113` | tenant is a checked UUID and key is a hex digest (CWE-22) |
| `internal/spireupstream/plugin.go:398` | operator-configured public CA bundle path (CWE-22) |
| `internal/spireupstream/plugin.go:483` | operator-configured upstream-authority plugin config path (CWE-22) |
| `internal/stacksettings/stacksettings.go:136` | a file beside the stack's own CA certificate |
| `internal/store/dynamic_secret_lock_order_test.go:124` | fixed sibling path inside this package's own directory (CWE-22) |
| `internal/store/keyset_order_test.go:43` | the package's own source files (CWE-22) |
| `internal/store/migration_safety_test.go:87` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/store/privacy_schema_walk_test.go:53` | the store's own source files, found by a fixed pattern (CWE-22) |
| `internal/store/store_isolation_test.go:514` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/store/store_isolation_test.go:566` | test reads its own fixture/tempdir path (CWE-22, CWE-367) |
| `internal/succession/agent/approval_results.go:77` | agent-owned state directory, random filename |
| `internal/succession/delegation/durable.go:419` | signer-owned keystore directory selected at signer startup; fsync makes the scope rename durable (CWE-22) |
| `internal/succession/delegation/durable_test.go:190` | the test's own temp directory (CWE-22) |
| `internal/succession/delegation/durable_test.go:197` | the test's own temp directory (CWE-22) |
| `internal/succession/delegation/durable_test.go:214` | the test's own temp directory (CWE-22) |
| `internal/succession/delegation/durable_test.go:303` | the test's own temp directory (CWE-22) |
| `internal/succession/minter/spentstore.go:70` | signer-owned custody directory selected at signer startup (CWE-22). |
| `internal/succession/minter/spentstore.go:113` | claim path is signer-owned custody dir plus a fixed SHA-256 hex nonce digest (CWE-22). |
| `internal/supportbundle/supportbundle.go:432` | operator-invoked support bundle collecting its configured files (CWE-22) |
| `internal/supportbundle/supportbundle_test.go:97` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/supportbundle/supportbundle_test.go:101` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/supportbundle/supportbundle_test.go:154` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/telemetry/instanceid.go:21` | fixed instance-id file under the configured data dir (CWE-22) |
| `internal/tenantnames/callers_test.go:45` | a source file of this repository (CWE-22) |
| `internal/tenantseal/deployment_rotation.go:533` | operator-configured deployment file paths (CWE-22) |
| `internal/testutil/repotree/repotree.go:102` | go.mod above the test's own folder (CWE-22) |
| `internal/transit/persist.go:334` | the store's own sealed state file (CWE-22) |
| `internal/transit/persist_test.go:118` | reads the test's own sealed keyring file (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd.go:86` | build-time input named by the image build (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd.go:181` | audit input named by the operator (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd_test.go:60` | the test reads or writes only a path under its own t.TempDir (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd_test.go:63` | the test reads or writes only a path under its own t.TempDir (CWE-22) |
| `internal/tsa/http_test.go:52` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/tsa/http_test.go:107` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/tsa/http_test.go:112` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `internal/tsa/tsa_rfc3161_test.go:136` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/webui/source_digest_test.go:75` | console build inputs inside the repository (CWE-22) |
| `internal/webui/source_digest_test.go:82` | fixed repository path (CWE-22) |
| `scripts/perf/cmd/capacitycalibrate/main.go:343` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `scripts/perf/cmd/soakcapture/main_test.go:81` | test reads its own fixture/tempdir path (CWE-22) |
| `scripts/perf/cmd/soakgate/main.go:219` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `scripts/perf/cmd/soakgate/main_test.go:56` | test reads its own fixture/tempdir path (CWE-22) |
| `scripts/perf/cmd/soakgate/main_test.go:139` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/agentsign/main.go:69` | named on the command line by the release job (CWE-22) |
| `tools/agentsign/main.go:103` | named on the command line by the release job (CWE-22) |
| `tools/agentsign/main.go:118` | a build in the release folder (CWE-22) |
| `tools/cbomcoveragedoc/main.go:66` | operator/CI-supplied path to this repo's own generated page (CWE-22) |
| `tools/connectorsupportdoc/main.go:45` | fixed in-tree doc paths (CWE-22) |
| `tools/connectorsupportdoc/main_test.go:25` | fixed in-tree doc paths (CWE-22) |
| `tools/connectorsupportdoc/main_test.go:105` | fixed in-tree documentation contract |
| `tools/dodcensus/artifact.go:85` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/artifact.go:167` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/claims.go:64` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/claims.go:75` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/claims.go:79` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/kubernetes_posture_manifest_test.go:18` | test reads the exact committed runtime-proof source (CWE-22) |
| `tools/dodcensus/main.go:544` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/main_test.go:538` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:557` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:576` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:597` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:622` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:653` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:676` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:725` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/main_test.go:1199` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_closure.go:59` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:156` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:240` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:320` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:346` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:371` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:428` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:439` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:462` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:523` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:731` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/proof/launched.go:423` | gate-owned private directory created above (CWE-22) |
| `tools/dodcensus/proof/launched.go:603` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:1425` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2261` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2375` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2470` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2617` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2696` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/launched.go:2951` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:288` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:397` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:1241` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:1379` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/runtime.go:134` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime.go:155` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime.go:226` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime.go:452` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime.go:1203` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime.go:1568` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime_runner.go:101` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime_runner.go:788` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime_runner.go:927` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime_runner.go:971` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:389` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:539` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:593` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:597` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/dodcensus/secret_integrations_manifest_test.go:115` | test reads the exact committed substrate source (CWE-22) |
| `tools/dodcensus/secret_integrations_manifest_test.go:147` | test reads the exact committed runtime proof source (CWE-22) |
| `tools/dodcensus/shard.go:53` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/dodcensus/shard.go:239` | developer tool reading the shard receipts it is pointed at (CWE-22) |
| `tools/editionledger/main.go:47` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/editionledger/main.go:60` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/featureparityreport/main.go:49` | explicit operator-selected local report output |
| `tools/notices/notices.go:100` | developer tool reading the programs it is pointed at (CWE-22) |
| `tools/notices/notices.go:242` | developer tool reading dependency license files (CWE-22) |
| `tools/notices/notices.go:259` | developer tool reading the repository (CWE-22) |
| `tools/notices/notices.go:319` | developer tool reading the repository (CWE-22) |
| `tools/notices/notices.go:401` | developer tool reading the folder it is pointed at (CWE-22) |
| `tools/notices/notices_test.go:89` | the folder this test wrote (CWE-22) |
| `tools/paidcode/boundary/list.go:89` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/paidcode/boundary/scan.go:82` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/paidcode/main.go:42` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/panos-standin/main.go:143` | the folder that the person named (CWE-22) |
| `tools/panos-standin/main.go:144` | the folder that the person named (CWE-22) |
| `tools/pluginstatement/main.go:44` | operator-supplied artifact path for a local signing tool (CWE-22) |
| `tools/pluginstatement/main.go:50` | operator-supplied artifact path (CWE-22) |
| `tools/pqclab/main.go:204` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/pqclab/main.go:269` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/pqclab/main_test.go:49` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/pqclab/main_test.go:53` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:86` | this registry directory's own list (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:174` | the SDK's own pyproject.toml in the checkout (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:182` | the SDK's own README in the checkout (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:257` | a wheel in this registry directory (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:295` | the npm pack output the release script names (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:327` | this registry directory's own document (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:419` | the jar and pom the release script built (CWE-22) |
| `tools/sdkpack/registry/handler.go:74` | a fixed directory and an escaped package name with no parent references (CWE-22) |
| `tools/sdkpack/registry/registry.go:61` | a file this tool just wrote under the operator's output directory (CWE-22) |
| `tools/sdkpack/registry/registry.go:99` | the registry directory's own manifest (CWE-22) |
| `tools/sdkpack/registry/registry.go:150` | a tracked file the release script listed (CWE-22) |
| `tools/sdkpack/registry/registry.go:170` | the license files that the release script wrote (CWE-22) |
| `tools/sdkpack/registry/registry.go:185` | the operator's file list (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:98` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:191` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:290` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:348` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:352` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/sdkpack/registry/registry_test.go:356` | the test reads files it wrote under its own temp dir (CWE-22) |
| `tools/siempack/main.go:60` | the operator's own output path (CWE-22) |
| `tools/siempack/main.go:65` | a listed file of the pack (CWE-22) |
| `tools/siempack/main_test.go:30` | test reads the repo's own shipped content (CWE-22) |
| `tools/siempack/main_test.go:105` | test reads the repo's own shipped content (CWE-22) |
| `tools/siempack/main_test.go:123` | test reads the repo's own shipped content (CWE-22) |
| `tools/trstctllint/docs_test.go:75` | test reads its own fixture/tempdir path (CWE-22) |
| `tools/trstctllint/licenseboundary/licenseboundary.go:40` | developer tool reading the repo paths it is pointed at (CWE-22) |
| `tools/trstctllint/upsertarbiter/sites_dump_test.go:30` | test-only maintenance dump to an operator-chosen path (CWE-22) |
| `tools/trstctllint/upsertarbiter/upsertarbiter.go:287` | migration files under the repository store package (CWE-22) |
| `tools/trstctllint/upsertarbiter/upsertarbiter_test.go:66` | test-only baseline dump to a path the operator chose via UPSERTARBITER_BASELINE_OUT (CWE-22) |

### G306 — CWE-276 Incorrect default permissions (file write) (193 sites)

| Location | Reason |
|---|---|
| `clients/signing/cmd/trstctl-ksp-register/main.go:88` | System32 images are world-readable; only administrators write there |
| `cmd/trstctl-agent/bootstrap_token_test.go:246` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-agent/edgeca_test.go:312` | deliberately loose fixture proves atomic replacement tightens the mode |
| `cmd/trstctl-agent/host_profile_census_test.go:22` | fixture executable written by this test (CWE-276) |
| `cmd/trstctl-agent/module_cmd.go:65` | a public key (CWE-276) |
| `cmd/trstctl-agent/module_cmd.go:122` | a public signature beside the file that the operator names (CWE-276) |
| `cmd/trstctl-agent/ssh_trust_fleet_policy_test.go:36` | executable fixture owned by this test; its executable bit is the behavior under test (CWE-276). |
| `cmd/trstctl-agent/ssh_trust_fleet_policy_test.go:50` | replace the owned executable fixture while retaining its mode (CWE-276). |
| `cmd/trstctl-agent/ssh_trust_fleet_policy_test.go:90` | owned executable fixture needed to check error-output suppression (CWE-276). |
| `cmd/trstctl-agent/sshkrl_test.go:58` | public KRL fixture checks the operator's existing mode |
| `cmd/trstctl-agent/sshtrust_test.go:82` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-agent/sshtrust_test.go:131` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-agent/sshtrust_test.go:158` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-agent/sshtrust_test.go:182` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-agent/sshtrust_test.go:224` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl-license/c0201_genkey_test.go:24` | the wide mode is the fixture (CWE-276) |
| `cmd/trstctl-license/main.go:69` | writes the license PUBLIC key/inspection output; public material (CWE-276) |
| `cmd/trstctl-signer/kms_gate_test.go:64` | fixture script in a test tempdir, executable by design (CWE-276) |
| `cmd/trstctl-signer/kms_wrap_adapter_test.go:109` | the test's own helper script (CWE-732) |
| `cmd/trstctl/backup_cmd_test.go:31` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `cmd/trstctl/c0466_backup_mode_unix_test.go:29` | intentionally loose old file proves the tightening (CWE-276) |
| `deploy/docker/dist_test.go:1254` | non-secret npm fixture manifest in t.TempDir (CWE-276) |
| `deploy/docker/dist_test.go:1257` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `deploy/docker/dist_test.go:1297` | fake npm shim in a test tempdir must be executable (CWE-276) |
| `deploy/helm/airgap_bundle_test.go:149` | the executable is a disposable fake Docker client inside this test's private temporary directory. |
| `deploy/helm/airgap_image_binding_test.go:20` | a disposable fake tool inside this test's private temporary directory must be executable (CWE-276) |
| `deploy/linux/allow_service_record_test.go:30` | a stand-in command of this test (CWE-276) |
| `docs/containment_scripts_test.go:44` | fixed names inside this test's own directory; its scripts must be executable by their owner (CWE-276, CWE-22) |
| `docs/lint_gate_test.go:94` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `ee/managedkeys/signerwiring/tenantkek_kms_test.go:61` | fixture script in a test tempdir; the mode is part of the fixture (CWE-276) |
| `ee/provider/oidc_login_keycloak_test.go:77` | lab realm with lab-only credentials, read by the container (CWE-276) |
| `internal/agent/destination/fs_unix_test.go:57` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/discovery/discovery_test.go:273` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/discovery/privatekey_test.go:34` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_test.go:26` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_test.go:73` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_test.go:109` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_test.go:169` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_test.go:226` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/drift/drift_unix_test.go:81` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) (world-readable) |
| `internal/agent/relay/adcsdatabase_test.go:53` | a test-owned executable stand-in (CWE-276). |
| `internal/agent/relay/adcsdatabase_test.go:268` | a test-owned executable stand-in (CWE-276). |
| `internal/agent/relay/adcsdecide_test.go:47` | a test-owned executable stand-in (CWE-276). |
| `internal/agent/relay/adcsforestread_test.go:48` | a test-owned executable stand-in (CWE-276). |
| `internal/agent/relay/adcsrevoke_test.go:46` | a test-owned executable stand-in (CWE-276). |
| `internal/agent/relay/hostexec_iis_test.go:133` | executable preflight fixtures |
| `internal/agent/relay/linked_predecessor_test.go:32` | a certificate of the test's own (CWE-276) |
| `internal/agent/relay/linked_predecessor_test.go:33` | the mode a service's key commonly has, which the test keeps (CWE-276) |
| `internal/agent/relay/native_probe_host_test.go:172` | fixture program that must not be run by this test (CWE-276) |
| `internal/agent/relay/recovery_check_test.go:31` | the fixture IS an executable; 0755 is its required mode (CWE-276) |
| `internal/agent/relay/starttls_stock_container_test.go:93` | the action is an executable (CWE-276) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:284` | the container's stock nginx config path, as the package installs it (CWE-276) |
| `internal/agent/relay/swtpm_host_key_journey_test.go:502` | the container's stock nginx defaults file (CWE-276) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:100` | the tpm2 provider config is not secret (CWE-276) |
| `internal/agent/relay/swtpm_host_key_l2_journey_test.go:464` | the container's stock dovecot config path (CWE-276) |
| `internal/agent/secretrender/c0266_c0267_harden_test.go:18` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/agent/secretrender/replace_windows_test.go:26` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/sshdiscovery/sshdiscovery_test.go:29` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/agent/sshkrl/install_test.go:61` | public KRL fixture checks that mode is preserved |
| `internal/agent/sshkrl/install_unix_test.go:27` | a public KRL fixture (committed testdata bytes) written under t.TempDir; sshd lists are world-readable |
| `internal/agent/sshkrl/reset_test.go:89` | a public KRL fixture in the test temp dir, world-readable as sshd needs (CWE-732). |
| `internal/agent/transport/regen_schema_test.go:43` | committed wire contract fixture, reviewed in the diff (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:41` | a public key, which everybody may read (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:45` | the test installs a program, which has to be executable (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:356` | the test writes the owner's consent file as the setup does (CWE-276) |
| `internal/agent/upgradeguard/guard_test.go:390` | the test installs a program, which has to be executable (CWE-276) |
| `internal/agentid/receiver/vector_test.go:225` | public test data in the documentation |
| `internal/api/openapi_golden_test.go:62` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/api/vault_compat_contract_test.go:249` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/approvalauthority/log.go:117` | public key (CWE-276) |
| `internal/backup/full_manifest_io_test.go:24` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/ca/profilelint/profilelint_test.go:241` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/ca/profilelint/profilelint_test.go:254` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/cbom/hostsource/hostsource_test.go:23` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/cli/access_tunnel_cap_cr037_test.go:24` | intentionally public old file proves the new kubeconfig is replaced with private mode (CWE-732) |
| `internal/cli/cbom_scan_test.go:70` | the stand-in scanner must be executable (CWE-276) |
| `internal/cli/cbom_scan_test.go:87` | executable stand-in (CWE-276) |
| `internal/cli/cli_test.go:2730` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/cli/secret_scan_fixture_test.go:60` | executable fixture in an owned test directory (CWE-276) |
| `internal/cli/secret_scan_local.go:137` | a git hook must be executable; 0755 is the working minimum (CWE-276) |
| `internal/config/known_env_names_test.go:96` | a tracked source file, not a secret (CWE-732) |
| `internal/connector/localops_test.go:252` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/connector/stock_proxy_test.go:49` | the server's own user reads it (CWE-276) |
| `internal/connector/stock_proxy_test.go:159` | a throwaway key the server's user reads (CWE-276) |
| `internal/connector/wasm/host/gen/main.go:53` | a public build artifact at a fixed repository path (CWE-276, CWE-22). |
| `internal/connector/wasm/host/gen/main.go:57` | a public digest at a fixed repository path (CWE-276, CWE-22). |
| `internal/crypto/kmswrap/external_kms_self_test.go:82` | the test's own helper script (CWE-732) |
| `internal/crypto/kmswrap/external_kms_self_test.go:147` | the test's own helper script (CWE-732) |
| `internal/crypto/kmswrap/external_kms_self_test.go:160` | the test's own helper script (CWE-732) |
| `internal/crypto/kmswrap/external_kms_self_test.go:209` | the test's own executable fixture |
| `internal/crypto/mtls/c0539_identity_key_unix_test.go:25` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/crypto/mtls/c0539_identity_key_unix_test.go:37` | the test sets a loose mode to prove the refusal (CWE-276) |
| `internal/crypto/mtls/signer.go:209` | writes the PUBLIC CA trust anchor bundle; world-readable is intended, no key material (CWE-276) |
| `internal/crypto/mtls/signer.go:333` | writes the PUBLIC leaf certificate chain; the private key beside it is written 0600 (CWE-276) |
| `internal/crypto/secretfile/custody_windows_test.go:36` | public fixture contents (CWE-276) |
| `internal/crypto/secretfile/secretfile_test.go:90` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/crypto/tenantwrap/tenantwrap_test.go:110` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/crypto/tlsprobe/native_fallback_test.go:53` | fixture executable written by this test (CWE-276) |
| `internal/kmip/pykmip_client_test.go:111` | test-named files in the test's temp dir, readable by the container user (CWE-22, CWE-276) |
| `internal/kmip/pykmip_tenants_test.go:61` | test-named files in the test's temp dir, readable by the container user (CWE-22, CWE-276) |
| `internal/kms/tpm/swtpm_services_l2_test.go:214` | the services' users read the provider config (CWE-276) |
| `internal/kms/tpm/swtpm_services_l2_test.go:255` | the container's stock apache2 site directory (CWE-276) |
| `internal/kms/tpm/swtpm_services_l2_test.go:336` | MariaDB reads its option file as its own user (CWE-276) |
| `internal/projections/cbom_store_test.go:39` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/projections/discovery_store_test.go:93` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/projections/discovery_store_test.go:96` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/projections/released_event_versions_test.go:148` | a checked-in test list |
| `internal/projections/released_event_versions_test.go:223` | a checked-in test list |
| `internal/protocols/acme/certbot_client_test.go:225` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/protocols/ssh/ssh_test.go:143` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/reconcile/conformance/ca_ledgers_e2e_test.go:423` | step-ca's lab config, read by the container's user (CWE-276) |
| `internal/reconcile/kmipsource_pykmip_test.go:67` | test-named files in the test's temp dir, readable by the container's server user (CWE-22, CWE-276) |
| `internal/reconcile/kmipsource_pykmip_test.go:80` | a public certificate (CWE-276) |
| `internal/reconcile/kmipsource_pykmip_test.go:90` | test server configuration (CWE-276) |
| `internal/secrets/vault_test.go:147` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/secrets/vault_test.go:180` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/secretscan/gitleaks_binary_test.go:18` | only the test owner can run this fixture (CWE-276) |
| `internal/secretscan/gitleaks_options_test.go:73` | executable is an isolated test fixture |
| `internal/secretscan/gitleaks_options_test.go:212` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/secretscan/installer_retry_test.go:183` | a test-owned executable stand-in (CWE-276). |
| `internal/server/acme_dns01_propagation_stock_test.go:94` | a throwaway lab zone the container's own user reads |
| `internal/server/adcs_database_collect_served_test.go:46` | a test-owned executable stand-in (CWE-276). |
| `internal/server/adcs_decisions_served_test.go:50` | a test-owned executable stand-in (CWE-276). |
| `internal/server/adcs_pending_requests_served_test.go:103` | a test-owned executable stand-in (CWE-276). |
| `internal/server/adcs_revoke_relay_served_test.go:121` | a test-owned executable stand-in (CWE-276). |
| `internal/server/agent_workload_api_darwin_path_test.go:56` | test copies its own executable fixture (CWE-22) |
| `internal/server/agid_auto_trust_test.go:153` | test fixture executable in a private temp directory (CWE-732) |
| `internal/server/auth_unit_test.go:64` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/c0466_backup_file_mode_test.go:20` | the test plants a looser file to prove it is tightened (CWE-276) |
| `internal/server/cbom_served_test.go:188` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/codesign_cosign_lab_p9_test.go:58` | a public payload, signature and keys the cosign container reads (CWE-22) |
| `internal/server/codesign_cosign_rekor_lab_p9l2_test.go:88` | public payload, signature, bundle and keys the cosign container reads (CWE-22) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:40` | public lab inputs the tool containers read (CWE-22) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:39` | disposable lab inputs the container reads (CWE-22) |
| `internal/server/decoy_kubernetes_kind_lab_q6o2_test.go:64` | disposable lab configuration the kind node reads (CWE-22) |
| `internal/server/dod_connector_runtime_test.go:895` | public CA fixture (CWE-276) |
| `internal/server/host_agent_remote_served_test.go:405` | public CA certificate fixture (CWE-276) |
| `internal/server/host_agent_remote_served_test.go:631` | public CA fixture (CWE-276) |
| `internal/server/lab_openldap_test.go:106` | the container's directory server reads it; the key is a throwaway lab key (CWE-276) |
| `internal/server/mcp_authorization_keycloak_test.go:262` | public realm configuration the container reads (CWE-276) |
| `internal/server/mcp_authorization_keycloak_test.go:266` | public cache configuration the container reads (CWE-276) |
| `internal/server/oidc_client_secret_ref_served_test.go:139` | the unsafe mode is the case under test (CWE-276) |
| `internal/server/pam_served_test.go:958` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/pam_served_test.go:970` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:59` | public lab inputs the containers read (CWE-22) |
| `internal/server/protocols_served_spiffe_ssh_test.go:540` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/protocols_served_spiffe_ssh_test.go:594` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:588` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/secret_scan_version_served_test.go:26` | isolated executable scanner contract fixture (CWE-276) |
| `internal/server/secrets_scan_served_test.go:27` | isolated executable test fixture |
| `internal/server/secrets_scan_served_test.go:157` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/server.go:3919` | served CA certificate PEM is public material (CWE-276) |
| `internal/server/signer_authorization_test.go:134` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/signer_authorization_test.go:160` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/signer_authorization_test.go:246` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/ssh_certificate_lease_served_test.go:76` | public CA/KRL fixture in a test tempdir (CWE-276) |
| `internal/server/ssh_certificate_lease_served_test.go:107` | a public certificate in a test tempdir (CWE-276) |
| `internal/server/ssh_journey_served_test.go:281` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/tenant_approval_command_test.go:27` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/tenant_approval_command_test.go:60` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/tenant_approval_command_test.go:67` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/tenant_key_domain_kms_served_test.go:156` | fixture script in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/server/validation_dns_stock_test.go:195` | a throwaway lab zone the container's own user reads |
| `internal/signing/keystore_test.go:274` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/signing/signauth_secret_test.go:47` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `internal/signing/supervisor_test.go:181` | the test runs this script (CWE-276) |
| `internal/testutil/openssltest/openssltest_test.go:14` | fake openssl shim must be executable; 0700 is the minimum that runs (CWE-276) |
| `internal/trustbundlecmd/trustbundlecmd.go:105` | a public trust bundle at a build-time path (CWE-276) |
| `internal/trustbundlecmd/trustbundlecmd.go:113` | build evidence at a build-time path, not a secret (CWE-276) |
| `internal/trustbundlecmd/trustbundlecmd.go:202` | audit evidence at an operator path (CWE-276) |
| `scripts/gen-terraform-provider-routes/main.go:139` | generated Go source committed to the repo; world-readable by design (CWE-276) |
| `scripts/perf/cmd/capacitycalibrate/main.go:140` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/capacitycalibrate/main_test.go:183` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `scripts/perf/cmd/perfgate/main.go:56` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/scalegate/main.go:55` | developer tool writing a run receipt; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/soakcapture/main.go:106` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/soakgate/main.go:212` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `scripts/perf/cmd/spineburst/main.go:174` | developer tool writing repo/dist artifacts; the mode is intentional (CWE-276) |
| `tools/agentsign/main.go:136` | a public manifest (CWE-276) |
| `tools/dodcensus/proof/artifact_watch_linux_test.go:65` | private test fixture (CWE-276) |
| `tools/dodcensus/proof/artifact_watch_linux_test.go:91` | private test fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:339` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:358` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:388` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:473` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:486` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:507` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/dodcensus/proof/proof_test.go:510` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/editionledger/main.go:69` | a public documentation file (CWE-276) |
| `tools/notices/notices.go:301` | public files in a package (CWE-276) |
| `tools/paidcode/main.go:47` | a public documentation file (CWE-276) |
| `tools/trstctllint/eventsource/eventsource_test.go:101` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |
| `tools/trstctllint/idempotency/idempotency_test.go:241` | fixture file in a test tempdir; the mode is part of the fixture (CWE-276) |

### G401 — CWE-328 Use of weak hash (23 sites)

| Location | Reason |
|---|---|
| `internal/crypto/certinfo/certinfo.go:479` | display/lookup fingerprint in the industry-standard form; not a security control (CWE-328) |
| `internal/crypto/certinfo/exact_der_test.go:65` | verify the certificate store identifier |
| `internal/crypto/deviceattest/cvc.go:503` | verifying a CV signature that names SHA-1 (CWE-327) |
| `internal/crypto/jks/jceks.go:68` | the JCEKS integrity digest is SHA-1 by definition; verification only (CWE-328) |
| `internal/crypto/leafca.go:1172` | RFC 5280 4.2.1.2 method-1 SKID: an identifier, not integrity (CWE-328) |
| `internal/crypto/mysql_native_verifier.go:22` | MariaDB mysql_native_password's specified account verifier, not a general hash (CWE-328) |
| `internal/crypto/mysql_native_verifier.go:24` | same MariaDB protocol verifier (CWE-328) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:409` | mysql_native_password, when the server demands it (CWE-327) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:410` | mysql_native_password (CWE-327) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:411` | mysql_native_password (CWE-327) |
| `internal/crypto/opaque_x509.go:291` | RFC 5280 4.2.1.2 method-1 SKID: an identifier, not integrity (CWE-328) |
| `internal/crypto/pgsignin/pgsignin.go:297` | PostgreSQL's md5 password exchange, as the server demands it (CWE-327) |
| `internal/crypto/pgsignin/pgsignin.go:302` | PostgreSQL's md5 password exchange, as the server demands it (CWE-327) |
| `internal/crypto/pgsignin/pgsignin_test.go:183` | the test recomputes PostgreSQL's md5 password exchange (CWE-327) |
| `internal/crypto/pqc_x509.go:96` | key identifier, not integrity (CWE-328) |
| `internal/crypto/thumbprint.go:15` | an identifier a CA API requires, not integrity (CWE-328) |
| `internal/crypto/tls_channel_binding.go:45` | see the import: the protocol's defined digest, not an integrity control (CWE-328) |
| `internal/crypto/tsa.go:187` | RFC 5816 ESSCertIDv1 is defined over SHA-1; identifier only, v2 uses SHA-256 (CWE-328) |
| `internal/crypto/tsa_verify.go:115` | RFC 5816 ESSCertIDv1 certificate identifier, not a signature digest (CWE-328) |
| `internal/crypto/uuidv5.go:20` | RFC 4122 UUIDv5 public identifier, not a security digest. |
| `internal/crypto/weakkey/weakkey.go:139` | Debian blocklist entry format, not a security use of SHA-1 (CWE-328) |
| `internal/crypto/weakkey/weakkeytest/rsa.go:62` | Debian blocklist entry format, not a security use of SHA-1 (CWE-328) |
| `internal/crypto/websocket_accept.go:17` | RFC 6455 handshake identifier, not integrity (CWE-328) |

### G402 — CWE-295 Improper certificate validation (InsecureSkipVerify) (10 sites)

| Location | Reason |
|---|---|
| `internal/crypto/mtls/mtls.go:387` | operator-selected lab escape hatch, off by default, and |
| `internal/crypto/mtls/rawclient_test.go:101` | the test server models a KMIP server whose TLS stops at 1.2 (CWE-327) |
| `internal/crypto/mtls/reload_test.go:64` | reload probe of the test's own loopback listener; reads only the served serial, carries no data (CWE-295) |
| `internal/crypto/mtls/served_renewal_test.go:42` | reads which certificate the test's own loopback listener presents (CWE-295) |
| `internal/crypto/mtls/server_test.go:251` | test TLS client speaking to the test's own server (CWE-295) |
| `internal/crypto/mtls/tls_floor_test.go:34` | loopback test dial against the test's own self-signed server (CWE-295) |
| `internal/crypto/tlsprobe/native_fallback_test.go:24` | interoperability fixture pins TLS 1.2 to prove the native fallback preserves an existing supported listener. |
| `internal/crypto/tlsprobe/openssl_test.go:59` | negative control: this fixture must reject the TLS 1.3-only native probe. |
| `internal/crypto/tlsprobe/tlsprobe.go:234` | discovery inventories whatever cert is served; the connection is never trusted and never carries data (CWE-295) |
| `internal/crypto/trust/tls_test.go:172` | the test proves the check runs with verification off (CWE-295) |

### G403 — CWE-326 Inadequate encryption strength (RSA key size) (6 sites)

| Location | Reason |
|---|---|
| `internal/crypto/jose/bounds_test.go:52` | deliberately undersized key; the test proves the verifier refuses it (CWE-326) |
| `internal/crypto/keyinspect_test.go:126` | a deliberately weak RSA-1024 key, to prove it is named and rated weak (CWE-326) |
| `internal/crypto/possession_test.go:283` | a throwaway test root key |
| `internal/crypto/scep_test.go:127` | deliberately weak, to prove that it is refused by name |
| `internal/crypto/subject_key_floor_c0460_test.go:40` | deliberately weak, to prove the floor |
| `internal/crypto/weakkey/weakkey_test.go:515` | a deliberately weak RSA-1024 key, to prove it is rated weak (CWE-326) |

### G404 — CWE-338 Cryptographically weak PRNG (48 sites)

| Location | Reason |
|---|---|
| `clients/sdk/go/trstctl/client.go:313` | dedup token bound server-side to the caller's request, not a secret; the SDK stays outside the crypto boundary by design (CRYPTO-101) (CWE-338) |
| `clients/sdk/go/trstctl/client.go:314` | dedup token bound server-side to the caller's request, not a secret; the SDK stays outside the crypto boundary by design (CRYPTO-101) (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:23` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:50` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:69` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:70` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:87` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:96` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/backoff_test.go:114` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/bootstrap_token_test.go:429` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/bootstrap_token_test.go:435` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/bootstrap_token_test.go:443` | test jitter/shuffle, not a security decision (CWE-338) |
| `cmd/trstctl-agent/controller_channel.go:71` | reconnect jitter, not a security decision (CWE-338) |
| `cmd/trstctl-agent/inventory_resend.go:124` | retry jitter, not a secret (CWE-338) |
| `cmd/trstctl-agent/main.go:1131` | reconnect jitter, not a security decision (CWE-338) |
| `cmd/trstctl-agent/rotation_schedule_test.go:28` | jitter spread, not a security decision (CWE-338) |
| `cmd/trstctl-agent/rotation_schedule_test.go:61` | jitter spread (CWE-338) |
| `cmd/trstctl-agent/rotation_schedule_test.go:77` | jitter spread (CWE-338) |
| `cmd/trstctl-agent/rotation_schedule_test.go:88` | jitter spread (CWE-338) |
| `cmd/trstctl-agent/rotation_schedule_test.go:105` | jitter spread (CWE-338) |
| `internal/agent/k8s/informer.go:269` | reconnect jitter, not a security decision (CWE-338) |
| `internal/agent/relay/upgradedownload.go:96` | spreads the retries of a fleet; nothing secret (CWE-338) |
| `internal/audit/compare_test.go:329` | a repeatable test history |
| `internal/audit/compare_test.go:347` | repeatable test data, not a security decision (CWE-338) |
| `internal/audit/compare_test.go:463` | repeatable test data, not a security decision (CWE-338) |
| `internal/audit/history_warm_test.go:14` | repeatable test data, not a security decision (CWE-338) |
| `internal/audit/history_warm_test.go:43` | repeatable test data, not a security decision (CWE-338) |
| `internal/cli/cli.go:1347` | idempotency-key uniqueness suffix; deliberately outside the AN-3 boundary, not a secret (CWE-338) |
| `internal/crypto/scep_property_test.go:176` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/crypto/scep_property_test.go:215` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/crypto/sshkeys/property_test.go:100` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/crypto/sshkeys/property_test.go:162` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/crypto/x509_property_test.go:126` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/crypto/x509_property_test.go:175` | deterministic property-test name, not security randomness (CWE-338) |
| `internal/crypto/x509_property_test.go:196` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/discovery/adcs/membership_paths_test.go:48` | deterministic property-test permutations, never a cryptographic choice (CWE-330). |
| `internal/discovery/cloudsecret/generic_entropy_test.go:18` | a seeded fixture generator: reproducible test data, not a secret (CWE-338) |
| `internal/events/events.go:822` | retry backoff jitter, not a security decision (CWE-338) |
| `internal/events/tenant_metadata_view_test.go:120` | a fixed sequence of fixture events, not a secret |
| `internal/orchestrator/outbox.go:786` | retry backoff jitter, not a security decision (CWE-338) |
| `internal/protocols/acme/property_test.go:90` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/protocols/acme/property_test.go:144` | deterministic property-test stream, not security randomness (CWE-338) |
| `internal/protocols/ari/ari.go:94` | deterministic per-certificate renewal jitter (int64 seed reinterpreted for the PCG); scheduling spread, not a security decision (CWE-338, CWE-190) |
| `internal/query/adversarial_test.go:163` | test jitter/shuffle, not a security decision (CWE-338) |
| `internal/query/filter_test.go:150` | test shuffle, not a security decision (CWE-338) |
| `internal/secretscan/token_corpus_test.go:41` | a fixed, reproducible corpus of synthetic samples, not a secret (CWE-338) |
| `internal/server/secret_store_generic_entropy_served_test.go:26` | a seeded fixture generator: reproducible test data, not a secret (CWE-338) |
| `internal/store/key_state_admission.go:152` | a lock number that must only be unique among live sessions, not secret (CWE-338) |

### G405 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/crypto/pfx/certonly.go:368` | decrypting a legacy file's certificate contents only (CWE-327) |

### G501 — CWE-? (unmapped rule) (3 sites)

| Location | Reason |
|---|---|
| `internal/crypto/pgsignin/pgsignin.go:16` | PostgreSQL's md5 password exchange, used only when the server demands it (CWE-327) |
| `internal/crypto/pgsignin/pgsignin_test.go:7` | the test recomputes PostgreSQL's md5 password exchange (CWE-327) |
| `internal/crypto/tls_channel_binding.go:6` | MD5 is the digest NTLM's MsvAvChannelBindings field is defined as (MS-NLMP 3.1.5.1.2); it identifies a certificate inside an already authenticated response and protects nothing by itself (CWE-328) |

### G502 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/crypto/pfx/certonly.go:9` | legacy PKCS#12 files encrypt their certificate contents with 3DES; reading them needs it, and nothing here encrypts (CWE-327) |

### G504 — CWE-? (unmapped rule) (3 sites)

| Location | Reason |
|---|---|
| `internal/secretscan/repository_credential_test.go:11` | test-only stand-in host: serves the local git-http-backend; the toolchain is far past the CVE-2016-5386 fix (CWE-284) |
| `internal/server/secret_repository_https_fixture_test.go:7` | test-only local Git smart-HTTPS fixture (CWE-284) |
| `internal/server/secret_repository_private_clone_served_test.go:14` | test-only stand-in host: serves the local git-http-backend; the toolchain is far past the CVE-2016-5386 fix (CWE-284) |

### G505 — CWE-328 Weak hash import (SHA-1) (19 sites)

| Location | Reason |
|---|---|
| `internal/crypto/certinfo/certinfo.go:15` | SHA-1 only for the conventional certificate fingerprint identifier, never integrity (CWE-328) |
| `internal/crypto/certinfo/exact_der_test.go:10` | certificate store thumbprints use SHA-1 as an identifier |
| `internal/crypto/crewjamsaml/xmlenc/digest.go:6` | legacy SAML XML Encryption digest interoperability only (CWE-327) |
| `internal/crypto/deviceattest/cvc.go:11` | a card-verifiable certificate may name ECDSA/RSA with SHA-1; verified only, never produced (CWE-327) |
| `internal/crypto/jks/jceks.go:7` | a JCEKS keystore's integrity digest is defined over SHA-1; this only verifies existing files (CWE-328) |
| `internal/crypto/leafca.go:9` | SHA-1 only for RFC 5280 4.2.1.2 method-1 Subject Key Identifier derivation (CWE-328) |
| `internal/crypto/mysql_native_verifier.go:6` | MariaDB mysql_native_password specifies double SHA-1 for its account verifier (CWE-328) |
| `internal/crypto/mysqlsignin/mysqlsignin.go:15` | MySQL's mysql_native_password protocol requires SHA-1 (CWE-327) |
| `internal/crypto/opaque_x509.go:15` | SHA-1 only for RFC 5280 4.2.1.2 method-1 Subject Key Identifier derivation (CWE-328) |
| `internal/crypto/otp.go:7` | RFC 6238 TOTP's default HMAC hash, used as an HMAC, not a collision-resistant digest (CWE-327) |
| `internal/crypto/pfx/certonly.go:12` | the PKCS#12 KDF, legacy MACs and PBES2 default PRF are defined over SHA-1; this only verifies and decrypts existing files (CWE-328) |
| `internal/crypto/pqc_x509.go:6` | RFC 5280 4.2.1.2 method-1 key identifiers only (CWE-328) |
| `internal/crypto/thumbprint.go:6` | a certificate's SHA-1 thumbprint is the identifier some CA APIs address it by; it proves nothing (CWE-328) |
| `internal/crypto/tsa.go:20` | RFC 5816 ESSCertIDv1 is defined over SHA-1; identifier only, v2 uses SHA-256 (CWE-328) |
| `internal/crypto/tsa_verify.go:7` | RFC 5816 ESSCertIDv1 certificate identifier, not a signature digest (CWE-328) |
| `internal/crypto/uuidv5.go:6` | RFC 4122 UUIDv5 uses SHA-1 only for a public identity label, never integrity (CWE-328). |
| `internal/crypto/weakkey/weakkey.go:24` | the Debian blocklist format is defined over SHA-1 of the modulus text; not used for security (CWE-328) |
| `internal/crypto/weakkey/weakkeytest/rsa.go:8` | Debian's blocklist format is defined over SHA-1; not a security use (CWE-328) |
| `internal/crypto/websocket_accept.go:6` | RFC 6455 4.2.2 fixes SHA-1 for the WebSocket handshake's accept value: an identifier, not integrity (CWE-328) |

### G602 — CWE-118 Incorrect access of indexable resource (8 sites)

| Location | Reason |
|---|---|
| `internal/auth/tenantmap_test.go:137` | fixed-shape test data; the index is in range by construction (CWE-118) |
| `internal/connector/paloalto/paloaltotest/tree.go:91` | a path of one step returned above (CWE-125) |
| `internal/crypto/ctlog/ctlog_test.go:134` | fixed-shape test data; the index is in range by construction (CWE-118) |
| `internal/crypto/quicinitial/quicinitial.go:156` | i < pnLen <= 4, and the mask is one 16-byte AES block (CWE-129) |
| `internal/projections/graph_api_test.go:268` | fixed-shape test data; the index is in range by construction (CWE-118) |
| `internal/server/issuance_dispatcher_test.go:1639` | fixed-shape test data; the index is in range by construction (CWE-118) |
| `internal/server/local_signin_served_test.go:615` | i-1 is in range inside the i > 0 guard |
| `tools/dodcensus/managed_key_closure.go:759` | fixed-shape data inside a developer tool (CWE-118) |

### G701 — CWE-? (unmapped rule) (1 sites)

| Location | Reason |
|---|---|
| `internal/server/pam_discovery_mssql_lab_test.go:36` | fixed statements that set this lab up (CWE-89) |

### G702 — CWE-78 OS command injection (taint) (69 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/upgrade_windows_service_test.go:107` | the test runs this machine's tools and the programs it built (CWE-78) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:115` | the test runs this machine's tools and the programs it built (CWE-78) |
| `ee/auditcompliance/container_fixture_test.go:49` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `ee/auditcompliance/protected_archive_minio_fixture_test.go:42` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `ee/auditcompliance/report_object_lock_minio_served_test.go:45` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `ee/enterpriseauth/cr071_ldap_distrust_test.go:25` | this test reruns its own fixed binary with a fixed test selector, no shell or untrusted argument (CWE-78) |
| `internal/agent/discovery/pkcs11_softhsm_real_test.go:41` | fixed test-harness invocation of the OpenSC tool; the module path, token label and PIN come from the container harness environment, not from a request (CWE-78) |
| `internal/agent/sessionobserve/observer_linux_test.go:101` | the proof's own traffic script, named by the proof runner (CWE-78) |
| `internal/cli/secret_scan_fixture_test.go:89` | test operator's configured scanner queried only for its version without a shell (CWE-78) |
| `internal/crypto/secret/protected_darwin_test.go:61` | execute this test binary with a fixed test selector and no shell |
| `internal/crypto/ssh_signin_report_windows_test.go:33` | the fixed report script this test proves, run on the test host (CWE-78) |
| `internal/crypto/windependents/rotation_native_windows_test.go:279` | exact compiler-output digest verified by the parent; absolute regular lab binary, fixed argv, no shell or credential argument (CWE-78) |
| `internal/dynsecret/active_directory_signin_lab_test.go:64` | the lab runner's own container and stock Samba tools; no credential arguments (CWE-78) |
| `internal/dynsecret/active_directory_signin_lab_test.go:91` | the lab runner's own container, stock OpenLDAP tool, a deliberately wrong lab password (CWE-78) |
| `internal/netconfine/netconfine_linux.go:62` | re-executes this exact binary with validated helper arguments inside the new namespaces (CWE-78). |
| `internal/netconfine/netconfine_linux.go:140` | runs the launcher's own command line verbatim, without a shell, inside the confined network (CWE-78) |
| `internal/objectstore/minio_lock_test.go:43` | test runs a fixed local tool with the image the operator named (CWE-78) |
| `internal/protocols/est/differential_test.go:101` | test executes a fixed local tool or fixture it built itself (CWE-78) (-g: get cacerts) |
| `internal/server/audit_feed_lab_p5_test.go:227` | the runner's own lab container (CWE-78) |
| `internal/server/audit_feed_lab_p5_test.go:234` | the runner's own lab container (CWE-78) |
| `internal/server/cloud_workload_replacement_served_test.go:142` | validated 64-hex owned test container ID and constant stock-client program, separate argv, no shell (CWE-78) |
| `internal/server/codesign_cosign_lab_p9_test.go:67` | the lab runner names the network and the local cosign image (CWE-78) |
| `internal/server/codesign_cosign_rekor_lab_p9l2_test.go:101` | the lab runner names the network and the local cosign image (CWE-78) |
| `internal/server/codesign_notation_lab_p9_test.go:73` | the lab runner names the verified Notation binary (CWE-78) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:83` | the lab runner names the local tool images (CWE-78) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:44` | docker with the lab's own arguments and the runner's image (CWE-78) |
| `internal/server/decoy_kubernetes_kind_lab_q6o2_test.go:142` | kind and kubectl with the lab's own arguments (CWE-78) |
| `internal/server/discovery_certcentral_served_test.go:28` | runs this test executable with fixed arguments and no shell (CWE-78) |
| `internal/server/discovery_sectigo_served_test.go:26` | test executable with a fixed selector isolates the fixture trust root (CWE-78) |
| `internal/server/embedded_client_served_test.go:82` | opt-in container run of the same client (CWE-78) |
| `internal/server/est_libest_served_tls_policy_test.go:71` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/est_mtls_reenroll_served_test.go:171` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/pam_command_clickhouse_served_test.go:68` | stock curl against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_mongo_served_test.go:71` | stock Mongo shell against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_mysql_served_test.go:66` | stock client against this test's owned tunnel (CWE-78) |
| `internal/server/pam_command_redis_served_test.go:58` | stock Redis client against this test's owned tunnel (CWE-78) |
| `internal/server/pam_gateway_aws_console_served_test.go:199` | stock curl is confined to owned loopback gateway/federation fixtures; private body travels on stdin (CWE-78) |
| `internal/server/pam_gateway_aws_served_test.go:67` | pinned local fixture image, fixed script, host-owned credentials file (CWE-78) |
| `internal/server/pam_gateway_azure_served_test.go:89` | stock curl uses only the test-owned credential-free gateway tunnel (CWE-78) |
| `internal/server/pam_gateway_clickhouse_served_test.go:143` | the stock curl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_gcp_served_test.go:88` | stock curl uses only the test-owned credential-free gateway tunnel (CWE-78) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:175` | the stock kubectl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:198` | the stock kubectl against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:57` | fixed pinned fixture image and arguments (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:69` | fixed fixture-owned files and container (CWE-78) |
| `internal/server/pam_gateway_mongo_served_test.go:203` | the stock mongosh against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:49` | exact container id returned by this fixture, fixed destination (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:58` | fixture-owned container, fixed chown/chmod arguments (CWE-78) |
| `internal/server/pam_gateway_mysql_served_test.go:205` | the stock mysql client against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_redis_served_test.go:127` | the stock redis-cli against the test's own tunnel (CWE-78) |
| `internal/server/pam_gateway_snowflake_served_test.go:101` | stock curl against the test-owned gateway tunnel (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:154` | the lab's own OpenSSL binary and test-owned arguments (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:168` | the lab's own OpenSSL binary and test-owned arguments (CWE-78) |
| `internal/server/pqc_pilot_refusal_served_test.go:205` | the lab's own OpenSSL binary (CWE-78) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:67` | docker with the lab's own arguments and the runner's image (CWE-78) |
| `internal/server/protocols_served_stock_clients_test.go:314` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/redfish_mockup_served_test.go:79` | the interpreter and checkout the CI lab names, fixed arguments (CWE-78) |
| `internal/server/revocation_openssl_test.go:225` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:44` | the runner's own lab cluster and node (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:134` | the runner's own lab cluster (CWE-78) |
| `internal/server/secret_csi_lab_a238_test.go:177` | the runner's own lab cluster (CWE-78) |
| `internal/server/secret_dynamic_lease_rotation_container_test.go:60` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `internal/server/ssh_certificate_lease_served_test.go:62` | test executes a fixed local tool on its own temp files (CWE-78) |
| `internal/server/token_exchange_lab_m4_test.go:36` | the runner's own lab cluster (CWE-78) |
| `internal/server/token_exchange_lab_m4_test.go:70` | the runner's own lab cluster (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1328` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1370` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/proof/proof_test.go:1457` | test executes a fixed local tool or fixture it built itself (CWE-78) |
| `tools/dodcensus/runtime_runner.go:1036` | developer tool running fixed toolchain commands over the repo (CWE-78) |

### G703 — CWE-22 Path traversal (taint) (251 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/keycopy_cmd.go:100` | the administrator names the state folder (CWE-22) |
| `cmd/trstctl-agent/module_cmd.go:122` | a public signature beside the file that the operator names (CWE-276) |
| `cmd/trstctl-agent/module_cmd_test.go:120` | a file in the folder of this test (CWE-22) |
| `cmd/trstctl-agent/sshtrust_report_test.go:56` | committed stock KRL fixture bytes written under t.TempDir (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:366` | a folder that this test made (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:369` | under the folder that this test made (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:403` | a folder that this test made (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:431` | built by this test (CWE-22) |
| `cmd/trstctl-agent/upgrade_windows_service_test.go:449` | the folder that this test made (CWE-22) |
| `cmd/trstctl-authority/main.go:213` | a file that the operator named (CWE-22) |
| `cmd/trstctl-authority/main.go:249` | a file that the operator named (CWE-22) |
| `cmd/trstctl-license/main.go:153` | vendor operator explicitly selects the local CLI output path (CWE-22) |
| `cmd/trstctl-signer/rewrap_test.go:100` | test-only path under t.TempDir (CWE-22) |
| `cmd/trstctl/main.go:1383` | the operator's own backup path from the command line (CWE-22) |
| `cmd/trstctl/main.go:1384` | only takes rights away from the operator's own backup path (CWE-22) |
| `cmd/trstctl/ssh.go:189` | operator-selected local proof file is checked for regular type and private permissions before reading |
| `cmd/trstctl/ssh.go:196` | operator-selected local proof file is matched to the checked private regular inode before reading |
| `cmd/trstctl/stack.go:191` | a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22) |
| `cmd/trstctl/stack.go:212` | the folder that this run made under the backup folder (CWE-22) |
| `cmd/trstctl/stack.go:225` | a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22) |
| `cmd/trstctl/stack.go:316` | a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22) |
| `cmd/trstctl/stack.go:378` | a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22) |
| `cmd/trstctl/stack.go:419` | a fixed file name in the stack folder that the operator names on the command line (CWE-22) |
| `cmd/trstctl/stack_test.go:217` | test-only path under t.TempDir (CWE-22) |
| `deploy/evaluation/enterprise_test.go:37` | a file in the test's own temporary folder (CWE-22) |
| `deploy/helm/airgap_bundle_test.go:222` | receiver is a private test directory and name ranges over two fixed archive basenames. |
| `deploy/linux/allow_service_keycopy_test.go:28` | a path inside this test's folder (CWE-22) |
| `deploy/linux/allow_service_record_test.go:112` | paths inside this test's folder (CWE-22) |
| `docs/containment_scripts_test.go:44` | fixed names inside this test's own directory; its scripts must be executable by their owner (CWE-276, CWE-22) |
| `docs/provenance/authorship_test.go:103` | test walks the repo's own checkout; no hostile symlink exposure (CWE-22, CWE-367) |
| `ee/auditcompliance/retention_download_test.go:87` | the test's own archive under its t.TempDir (CWE-22) |
| `ee/auditcompliance/retention_download_test.go:152` | the test's own archive under its t.TempDir (CWE-22) |
| `ee/providerservices/served_harness_test.go:201` | test path inside its own tempdir (CWE-22) |
| `internal/agent/discovery/keystore_bcfks_test.go:22` | the test writes its fixture into its own t.TempDir() (CWE-22) |
| `internal/agent/discovery/keystore_jceks_test.go:30` | the test writes its fixture into its own t.TempDir() (CWE-22) |
| `internal/agent/discovery/keystore_multikey_test.go:23` | the test writes its fixture into its own t.TempDir() (CWE-22) |
| `internal/agent/observe/capture_linux_test.go:65` | the lab runner names the report path in the test environment, never a request (CWE-22) |
| `internal/agent/observe/capture_linux_test.go:146` | the lab runner names the report path in the test environment, never a request (CWE-22) |
| `internal/agent/relay/host_renew_pending.go:182` | both paths are agent-owned fixed state paths |
| `internal/agent/relay/host_renew_pending.go:242` | derived agent-owned state path |
| `internal/agent/relay/host_renew_pending.go:273` | derived agent-owned state path |
| `internal/agent/relay/host_renew_pending.go:314` | derived agent-owned state path |
| `internal/agent/relay/host_renew_pending.go:343` | derived agent-owned state path |
| `internal/agent/relay/host_renew_pending.go:408` | both paths are agent-owned state paths |
| `internal/agent/relay/host_renew_pending.go:511` | derived agent-owned state path |
| `internal/agent/relay/hostrollback.go:1017` | both paths are inside the validated agent-local state directory (CWE-22) |
| `internal/agent/relay/k8ssecret_kind_e2e_test.go:84` | the cluster CA file the kind job exports (CWE-22) |
| `internal/agent/relay/rollout_test.go:120` | a path inside this test's folder (CWE-22) |
| `internal/agent/servicelog/file.go:36` | fixed name in the agent's own log folder (CWE-22) |
| `internal/agent/servicelog/service_windows.go:53` | below ProgramData or beside the agent's key; its owner is checked next (CWE-22) |
| `internal/agent/servicelog/service_windows.go:59` | a fixed name below the folder just checked (CWE-22) |
| `internal/agent/servicelog/service_windows.go:77` | this check is what refuses a link or another account's path (CWE-22) |
| `internal/agent/sessionobserve/observer_linux.go:369` | a cgroup directory named by the kernel in /proc, under the cgroup mount (CWE-22) |
| `internal/agent/sessionobserve/observer_linux_test.go:133` | the proof names its report path in the environment, never a request (CWE-22) |
| `internal/agent/sshkrl/install.go:361` | staged path is created in the bound target directory by CreateTemp |
| `internal/agent/sshkrl/install.go:362` | target is an absolute operator path bound to sshd's effective RevokedKeys path |
| `internal/agent/sshkrl/install.go:381` | path is a derived predecessor name inside the checked private rollback directory |
| `internal/agent/sshkrl/install.go:386` | read only the derived predecessor in the checked private rollback directory |
| `internal/agent/sshkrl/install.go:410` | target is a derived predecessor name inside the checked private rollback directory |
| `internal/agent/sshkrl/install_unix_test.go:27` | a public KRL fixture (committed testdata bytes) written under t.TempDir; sshd lists are world-readable |
| `internal/agent/sshtrust/sshd_live_test.go:115` | temp file beside the harness-owned sshd config in a test dir (CWE-22) |
| `internal/agent/sshtrust/sshd_live_test.go:131` | atomic replace of the harness-owned sshd config in a test dir (CWE-22) |
| `internal/approvalauthority/authority_test.go:298` | a file of this test (CWE-22) |
| `internal/approvalauthority/authority_test.go:306` | a file of this test (CWE-22) |
| `internal/approvalauthority/authority_test.go:313` | a file of this test (CWE-22) |
| `internal/backup/full_manifest_io_test.go:144` | test writes its own fixture path (CWE-22) |
| `internal/ca/adcs/kerberos_lab_test.go:33` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/ca/letsencrypt/dnspersist_pebble_test.go:44` | the runner's copy of Pebble's test root (CWE-22) |
| `internal/ca/letsencrypt/revoke_authorized_pebble_test.go:47` | the runner's copy of Pebble's test root (CWE-22) |
| `internal/ca/profilelint/profilelint_test.go:146` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/ca/profilelint/profilelint_test.go:173` | non-secret fixture directory in t.TempDir (CWE-22, CWE-276) |
| `internal/ca/profilelint/profilelint_test.go:241` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/ca/profilelint/profilelint_test.go:254` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/ca/shellca/shellca_test.go:161` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/ca/shellca/shellca_test.go:182` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/cli/certificate_key_attestation_test.go:90` | test writes under t.TempDir (CWE-22) |
| `internal/cli/pcas_succession_approval_test.go:59` | test writes under t.TempDir |
| `internal/cli/pcas_succession_approval_test.go:130` | test writes under t.TempDir |
| `internal/cli/secret_scan_fixture_test.go:85` | metadata-only check of the test operator's scanner path, required below to be an absolute regular executable (CWE-22) |
| `internal/config/config.go:6199` | operator-configured local file path from deployment config (CWE-22) |
| `internal/config/config.go:6218` | operator-configured local file path from deployment config (CWE-22) |
| `internal/connector/wasm/host/gen/main.go:37` | a developer tool reading the module the make target just built (CWE-22). |
| `internal/connector/wasm/host/gen/main.go:53` | a public build artifact at a fixed repository path (CWE-276, CWE-22). |
| `internal/connector/wasm/host/gen/main.go:57` | a public digest at a fixed repository path (CWE-276, CWE-22). |
| `internal/crypto/kerberos/client_test.go:87` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/crypto/kerberos/lab_kdc_test.go:30` | lab password file named by the test environment, never by a request (CWE-22) |
| `internal/crypto/rdp/process_linux.go:83` | operator-installed helper; absolute regular protected executable, executed by this open FD (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:72` | only the parent-created ACL-restricted native fixture directory, before installing the request handler (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:96` | validated parent-owned directory plus constant filename; request-derived nonce is validated hex file content only (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:183` | explicit local lab artifact reference, required absolute regular non-symlink file and exact build hash below (CWE-22) |
| `internal/crypto/windependents/rotation_native_windows_test.go:187` | same bounded regular lab executable, read only to compare the independently recorded compiler-output digest (CWE-22) |
| `internal/dynsecret/active_directory_signin_lab_test.go:39` | the lab runner's own CA file (CWE-22) |
| `internal/dynsecret/active_directory_signin_lab_test.go:43` | the lab runner's own protected password file (CWE-22) |
| `internal/dynsecret/ldap_dynamic_lab_test.go:33` | the lab runner's own protected password file (CWE-22) |
| `internal/dynsecret/windows_accounts_lab_test.go:45` | runner-provided lab path (CWE-22) |
| `internal/kmip/pykmip_client_test.go:111` | test-named files in the test's temp dir, readable by the container user (CWE-22, CWE-276) |
| `internal/kmip/pykmip_tenants_test.go:61` | test-named files in the test's temp dir, readable by the container user (CWE-22, CWE-276) |
| `internal/perf/breakdown.go:229` | the operator running the perf harness names this report file in TRSTCTL_PERF_SQL_TOP (CWE-22) |
| `internal/pluginhost/raw_api_boundary_test.go:34` | writes fixed manifest name only under the owned t.TempDir (CWE-22). |
| `internal/protocols/acme/certbot_client_test.go:275` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:291` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/acme/certbot_client_test.go:308` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/cmp/openssl_client_test.go:168` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/cmp/openssl_client_test.go:178` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/protocols/est/differential_test.go:166` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:134` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/protocols/scep/sscep_client_test.go:196` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/protocols/scep/sscep_client_test.go:205` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/reconcile/kmipsource_pykmip_test.go:67` | test-named files in the test's temp dir, readable by the container's server user (CWE-22, CWE-276) |
| `internal/secretscan/gitleaks.go:688` | scanner path is resolved before it is used |
| `internal/secretscan/gitleaks.go:922` | the scan target's own config file, under an allowed root (CWE-22) |
| `internal/secretscan/move_test.go:38` | locates the pinned gitleaks binary in known tool dirs (CWE-22) |
| `internal/secretscan/repository_config_admission_test.go:82` | checks the test-owned temporary files |
| `internal/secretscan/thirdparty_m0055_test.go:58` | test-owned temp path |
| `internal/secretscan/thirdparty_signature_test.go:54` | test-owned temp path |
| `internal/server/agent_expired_served_test.go:79` | test-owned directory and fixed names (CWE-22) |
| `internal/server/agent_workload_api_darwin_path_test.go:51` | test reads the binary it just built (CWE-22) |
| `internal/server/agent_workload_api_darwin_path_test.go:56` | test copies its own executable fixture (CWE-22) |
| `internal/server/agid_auto_trust_test.go:185` | test inspects the staged binding path it was handed (CWE-22) |
| `internal/server/audit_archive_download_served_test.go:210` | the test's own archive under its t.TempDir (CWE-22) |
| `internal/server/audit_archive_download_served_test.go:216` | the test's own archive under its t.TempDir (CWE-22) |
| `internal/server/audit_feed_index_template_lab_test.go:50` | the repository's own shipped content (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:35` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:107` | the runner's mounted rsyslog output (CWE-22) |
| `internal/server/audit_feed_lab_p5_test.go:161` | the runner's mounted rsyslog output (CWE-22) |
| `internal/server/audit_feed_relp_lab_test.go:29` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_relp_lab_test.go:73` | the runner's lab output file (CWE-22) |
| `internal/server/audit_feed_rsyslog_content_lab_test.go:28` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_rsyslog_content_lab_test.go:72` | the runner's lab output file (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:29` | the runner's lab CA (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:33` | the runner's lab client certificate and key (CWE-22) |
| `internal/server/audit_feed_syslog_mtls_lab_test.go:82` | the runner's lab output file (CWE-22) |
| `internal/server/backup.go:363` | the backup file that this run opened for the operator (CWE-22) |
| `internal/server/backup.go:813` | operator-invoked backup/restore over its own configured directory (CWE-22) |
| `internal/server/backup.go:1213` | the private folder that this restore has just made for itself (CWE-22) |
| `internal/server/backup.go:1276` | a fixed name inside the private restore stage that this call made (CWE-22) |
| `internal/server/backup_leftovers.go:25` | the backup folder that this run creates (CWE-22) |
| `internal/server/backup_leftovers.go:42` | an entry that this run wrote into the backup folder (CWE-22) |
| `internal/server/backup_reports.go:117` | the staging tree is this backup's own temp directory (CWE-22) |
| `internal/server/backup_reports_test.go:158` | test restores its own backup fixture |
| `internal/server/backup_stream_served_test.go:81` | the test damages its own backup set in its temporary folder (CWE-22) |
| `internal/server/bundled_pg_stop_test.go:179` | the private folder of the server that this test started (CWE-22) |
| `internal/server/cbom_cyclonedx_jsf_served_test.go:116` | the lab run's own evidence directory (CWE-22) |
| `internal/server/cbom_cyclonedx_jsf_served_test.go:119` | the lab run's own evidence directory (CWE-22) |
| `internal/server/codesign_cosign_lab_p9_test.go:58` | a public payload, signature and keys the cosign container reads (CWE-22) |
| `internal/server/codesign_cosign_rekor_lab_p9l2_test.go:88` | public payload, signature, bundle and keys the cosign container reads (CWE-22) |
| `internal/server/codesign_notation_lab_p9_test.go:66` | the lab trust policy in the test's own temp directory (CWE-22) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:40` | public lab inputs the tool containers read (CWE-22) |
| `internal/server/codesign_pkcs11_lab_p9_test.go:69` | the lab runner's build output (CWE-22) |
| `internal/server/compose_e2e_tls_test.go:160` | fixed helper filename below this test's private t.TempDir; source bytes are never a path (CWE-22). |
| `internal/server/compose_e2e_tls_test.go:240` | fixed script filename below this test's private t.TempDir; test call text is file content, never a path (CWE-22). |
| `internal/server/compose_e2e_tls_test.go:398` | fixed invalid.pem filename below this test's private t.TempDir; deliberately invalid public fixture bytes are content only (CWE-22). |
| `internal/server/cr039_redis_gateway_tls_served_test.go:25` | fixed fixture file under t.TempDir (CWE-22) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:39` | disposable lab inputs the container reads (CWE-22) |
| `internal/server/decoy_files_container_lab_q6o1_test.go:50` | the lab runner's build output (CWE-22) |
| `internal/server/decoy_kubernetes_kind_lab_q6o2_test.go:64` | disposable lab configuration the kind node reads (CWE-22) |
| `internal/server/embedded_client_served_test.go:135` | the test's own tempdir (CWE-22) |
| `internal/server/enrollment_relay_served_test.go:54` | the parent test supplies a freshly created public-CA fixture path to this helper process (CWE-22). |
| `internal/server/leaf_revocation_pointers_served_test.go:154` | a folder that the person who runs this test names (CWE-22) |
| `internal/server/leaf_revocation_pointers_served_test.go:171` | the test's own folder and fixed names (CWE-22) |
| `internal/server/m0055_private_copy_served_test.go:58` | test-owned temp path |
| `internal/server/m0055_third_party_swap_served_test.go:31` | test-owned temp path |
| `internal/server/m0055_third_party_swap_served_test.go:56` | test-owned temp path |
| `internal/server/pam_agent_launcher_served_test.go:38` | the launched agent writes beside the path its own test named (CWE-22) |
| `internal/server/pam_agent_launcher_served_test.go:47` | the launched agent writes beside the path its own test named (CWE-22) |
| `internal/server/pam_desktop_served_test.go:187` | one of two fixed owned native fixture credential paths, selected by the test (CWE-22) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:47` | test reads the cluster CA its runner wrote (CWE-22) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:162` | the kubeconfig the CLI wrote for this test (CWE-22) |
| `internal/server/pam_gateway_mongo_served_test.go:46` | fixed file name in test-owned directory (CWE-22) |
| `internal/server/pam_gateway_mongo_served_test.go:49` | fixed file name in test-owned directory (CWE-22) |
| `internal/server/pam_gateway_mysql_served_test.go:46` | fixed test-only path beneath t.TempDir (CWE-22) |
| `internal/server/pam_gateway_private_ca_served_test.go:88` | the fixture's own data directory (CWE-22) |
| `internal/server/pam_gateway_redis_served_test.go:48` | fixed fixture files under t.TempDir (CWE-22) |
| `internal/server/pam_served_test.go:747` | fixed fixture file names in the test-owned directory (CWE-22) |
| `internal/server/pam_webconsole_served_test.go:579` | the operator-named handshake directory of an opt-in test run, with constant file names (CWE-22) |
| `internal/server/pam_webconsole_served_test.go:583` | the operator-named handshake directory of an opt-in test run, with constant file names (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:59` | public lab inputs the containers read (CWE-22) |
| `internal/server/pqc_posture_two_hosts_lab_a176_test.go:100` | the lab runner's build output (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:328` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:706` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/server/protocols_served_stock_clients_test.go:747` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:761` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/protocols_served_stock_clients_test.go:783` | test reads its own fixture/tempdir path (CWE-22) |
| `internal/server/protocols_served_tsa_test.go:192` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/protocols_served_tsa_test.go:201` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `internal/server/restore_consistency.go:76` | the restored backup set's own event log, under the isolated target (CWE-22) |
| `internal/server/run.go:1672` | operator-configured local file path from deployment config (CWE-22) |
| `internal/server/secret_dynamic_lease_rotation_served_test.go:59` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/server/secret_render_served_test.go:69` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_render_served_test.go:146` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_render_served_test.go:222` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_render_served_test.go:227` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_render_served_test.go:234` | the test's own temp file or the lab directory the runner created (CWE-22) |
| `internal/server/secret_third_party_scan_signature_served_test.go:44` | test-owned temp path |
| `internal/server/secret_third_party_scan_signature_served_test.go:50` | test-owned temp path |
| `internal/server/secrets_scan_served_test.go:324` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/server/signer_authorization_test.go:246` | fixture file in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/server/spire_jwt_authorities_container_test.go:318` | test writes into its own temp directory (CWE-22) |
| `internal/server/ssh_krl_adoption_served_test.go:55` | target is a fixed name under t.TempDir, not request-derived |
| `internal/server/ssh_trust_fleet_openssh_test.go:215` | retain the owned generated public certificate beside its fixture key; no external path input (CWE-22). |
| `internal/server/vault_compat_served_test.go:195` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:156` | test reads the cluster CA its runner wrote (CWE-22) |
| `internal/signing/keystore.go:430` | both absolute paths passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore.go:463` | both absolute paths passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore.go:483` | finalPath passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore.go:490` | both absolute paths passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore.go:501` | tmpPath passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore.go:705` | path passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/signing/keystore_test.go:233` | test path inside its own tempdir/checkout (CWE-22) |
| `internal/signing/revocation.go:148` | path passed the explicit signer-keystore confinement check above (CWE-22) |
| `internal/succession/delegation/durable_test.go:230` | the test's own temp directory (CWE-22) |
| `internal/testutil/openssltest/openssltest.go:89` | test-support helper probing fixed well-known openssl paths; not linked into served binaries (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd.go:102` | build-time output path named by the image build (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd.go:105` | a public trust bundle at a build-time path (CWE-276) |
| `internal/trustbundlecmd/trustbundlecmd.go:113` | build evidence at a build-time path, not a secret (CWE-276) |
| `internal/trustbundlecmd/trustbundlecmd.go:181` | audit input named by the operator (CWE-22) |
| `internal/trustbundlecmd/trustbundlecmd.go:202` | audit evidence at an operator path (CWE-276) |
| `internal/tsa/http_test.go:103` | fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276) |
| `internal/tsa/http_test.go:112` | test reads its own fixture/tempdir path (CWE-22, CWE-276) |
| `scripts/ci/federationlicense/main.go:48` | the file that the rehearsal names (CWE-22) |
| `tools/agentsign/main.go:69` | named on the command line by the release job (CWE-22) |
| `tools/agentsign/main.go:103` | named on the command line by the release job (CWE-22) |
| `tools/agentsign/main.go:118` | a build in the release folder (CWE-22) |
| `tools/agentsign/main.go:136` | a public manifest (CWE-276) |
| `tools/dodcensus/main_test.go:543` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:563` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:581` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:608` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:638` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:663` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:686` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:740` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/main_test.go:1511` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:248` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:328` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:467` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:531` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/managed_key_manifest_test.go:743` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/proof/launched.go:1344` | developer tool probing repo/toolchain paths, not a served binary (CWE-22) |
| `tools/dodcensus/proof/proof.go:98` | developer tool probing repo/toolchain paths, not a served binary (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:293` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:402` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/proof/proof_test.go:1487` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/runtime_runner.go:1015` | developer tool probing repo/toolchain paths, not a served binary (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:394` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/dodcensus/runtime_runner_test.go:547` | test path inside its own tempdir/checkout (CWE-22) |
| `tools/notices/notices.go:242` | developer tool reading dependency license files (CWE-22) |
| `tools/sdkpack/registry/ecosystems.go:29` | a path under the operator's registry output directory (CWE-22) |
| `tools/sdkpack/registry/handler.go:74` | a fixed directory and an escaped package name with no parent references (CWE-22) |
| `tools/trstctllint/upsertarbiter/sites_dump_test.go:30` | test-only maintenance dump to an operator-chosen path (CWE-22) |
| `tools/trstctllint/upsertarbiter/upsertarbiter_test.go:66` | test-only baseline dump to a path the operator chose via UPSERTARBITER_BASELINE_OUT (CWE-22) |

### G704 — CWE-918 Server-side request forgery (taint) (95 sites)

| Location | Reason |
|---|---|
| `cmd/trstctl-agent/offboarded.go:101` | the local socket that systemd names for this service (CWE-918) |
| `cmd/trstctl/connector.go:452` | CLI calling the operator-specified connector base URL; their own target (CWE-918) |
| `cmd/trstctl/connector.go:472` | CLI calling the operator-specified connector base URL; their own target (CWE-918) |
| `ee/auditcompliance/report_dispatch_served_test.go:65` | the address is this test's own local sink (CWE-918) |
| `ee/auditcompliance/served_harness_test.go:151` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `ee/auditcompliance/served_harness_test.go:164` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `ee/policyfleet/worker.go:144` | the address was named by an administrator of this installation and the client holds it to the outbound guard and to one origin. |
| `ee/providerservices/billing_sync.go:130` | the operator's configured billing endpoint, through the egress-guarded client (CWE-918) |
| `ee/providerservices/served_harness_test.go:161` | the harness's own loopback httptest server (CWE-918) |
| `ee/providerservices/served_harness_test.go:172` | the harness's own loopback httptest server (CWE-918) |
| `internal/agent/enrollproxy/proxy.go:249` | the destination host is the operator-configured upstream, |
| `internal/agent/relay/k8ssecret_kind_e2e_test.go:108` | the kind cluster API server the job exports (CWE-918) |
| `internal/agent/relay/k8ssecret_kind_e2e_test.go:117` | the kind cluster API server the job exports (CWE-918) |
| `internal/agent/workloadapi/attest_linux_test.go:29` | the parent test hands its own temporary socket's path to this helper process (CWE-918). |
| `internal/agent/workloadapi/attest_mount_namespace_linux_test.go:81` | this fixture connects to the test's own local socket (CWE-918). |
| `internal/cmdbsync/servicenow.go:95` | the administrator's registered instance, through the outbound guard and bound to its origin (CWE-918). |
| `internal/crypto/kerberos/client_test.go:115` | the test's own loopback httptest server (CWE-918) |
| `internal/crypto/kerberos/client_test.go:125` | the test's own loopback httptest server (CWE-918) |
| `internal/crypto/windependents/rotation_native_windows_test.go:131` | both exact listener addresses validated as literal loopback before handler installation; only a validated 16-byte hex nonce varies (CWE-918) |
| `internal/crypto/windependents/rotation_native_windows_test.go:136` | fixed validated loopback origin, bounded client and all redirects refused (CWE-918) |
| `internal/discovery/cloudcert/httpfetch.go:55` | fetches the cloud provider endpoint declared by the operator's discovery source (CWE-918) |
| `internal/dns/azuredns/record_set_test.go:20` | the request goes to the fake service of this test (CWE-918) |
| `internal/dns/route53/record_set_test.go:21` | the request goes to the fake service of this test (CWE-918) |
| `internal/dynsecret/clickhouse.go:183` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/couchbase.go:188` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/elasticsearch.go:239` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/esxi.go:160` | the operator's configured host through the pinned, egress-guarded client (CWE-918) |
| `internal/dynsecret/github_app.go:327` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/hosted_api.go:66` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/ibm_api_connect.go:252` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/milvus.go:184` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/mongodb_atlas.go:237` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/mongodb_atlas.go:264` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/network_api.go:158` | the operator's configured device endpoint through the pinned, egress-guarded client (CWE-918) |
| `internal/dynsecret/oauth_client_credentials.go:436` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/providers_real.go:1999` | the authority host is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/rabbitmq.go:248` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/rabbitmq.go:292` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/redfish.go:130` | the operator's configured controller through the pinned, egress-guarded client (CWE-918) |
| `internal/dynsecret/signin_check.go:286` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/snowflake.go:338` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/tailscale.go:203` | the endpoint is operator configuration, sent through the SSRF-guarded client (CWE-918) |
| `internal/dynsecret/vcenter_sso.go:229` | the operator's configured appliance through the pinned, egress-guarded client (CWE-918) |
| `internal/dynsecret/vcenter_sso.go:246` | same configured appliance (CWE-918) |
| `internal/estate/collect.go:243` | the address was registered by an administrator of the estate and the client holds it to the outbound guard and to one origin. |
| `internal/itsm/itsm.go:222` | the operator's or tenant's configured ticket system, through the egress-guarded client (CWE-918) |
| `internal/netconfine/netconfine_linux_test.go:62` | the probe dials the test's own listeners to show which the confinement lets through |
| `internal/netconfine/netconfine_linux_test.go:75` | the test names its own socket path in the environment (CWE-918) |
| `internal/scanannotate/registry_stock_test.go:35` | the loopback stock registry the operator names in TRSTCTL_A174L2_REGISTRY for this env-gated test (CWE-918) |
| `internal/scanannotate/registry_stock_test.go:43` | the loopback stock registry the operator names in TRSTCTL_A174L2_REGISTRY for this env-gated test (CWE-918) |
| `internal/scanannotate/registry_stock_test.go:66` | the loopback stock registry the operator names in TRSTCTL_A174L2_REGISTRY for this env-gated test (CWE-918) |
| `internal/scanannotate/registry_stock_test.go:68` | the loopback stock registry the operator names in TRSTCTL_A174L2_REGISTRY for this env-gated test (CWE-918) |
| `internal/server/access_admin_served_test.go:376` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `internal/server/access_admin_served_test.go:387` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `internal/server/agent_upgrade_campaign_conflict_served_test.go:67` | the test sends to its own loopback server |
| `internal/server/application_ticket_exchange.go:52` | the operator's configured ticket binding, through the egress-guarded client (CWE-918) |
| `internal/server/audit_feed_index_template_lab_test.go:33` | the runner's own lab search engine (CWE-918) |
| `internal/server/audit_feed_index_template_lab_test.go:38` | the runner's own lab search engine (CWE-918) |
| `internal/server/audit_feed_lab_p5_test.go:54` | the runner's own lab search engine (CWE-918) |
| `internal/server/audit_feed_lab_p5_test.go:61` | the runner's own lab search engine (CWE-918) |
| `internal/server/audit_feed_outbox.go:171` | the tenant's saved audit feed, through the egress-guarded client (CWE-918) |
| `internal/server/auth.go:468` | the operator's configured https token endpoint (CWE-918) |
| `internal/server/auth_served_test.go:396` | the address of this test's own server (CWE-918) |
| `internal/server/auth_served_test.go:405` | the address of this test's own server (CWE-918) |
| `internal/server/c0312_history_read_load_served_test.go:102` | fixed routes of the test's own server (CWE-918) |
| `internal/server/c0312_history_read_load_served_test.go:108` | fixed routes of the test's own server (CWE-918) |
| `internal/server/cmdb_certificate_export.go:255` | the operator's configured CMDB instance, through the egress-guarded client (CWE-918) |
| `internal/server/cmdb_certificate_export.go:277` | the operator's configured CMDB instance, through the egress-guarded client (CWE-918) |
| `internal/server/ct_inclusion.go:242` | the reviewed CT log URL, through the egress-guarded client (CWE-918) |
| `internal/server/ct_submission.go:380` | the reviewed CT log URL, through the egress-guarded client (CWE-918) |
| `internal/server/discovery_sectigo.go:117` | the source's saved endpoint, through the egress-guarded client (CWE-918) |
| `internal/server/keycloak_bridge_test.go:121` | only the fixture's loopback listener (CWE-918) |
| `internal/server/machine_login_tenant_hint_served_test.go:15` | the harness's own loopback httptest server (CWE-918) |
| `internal/server/observer_events.go:95` | the tenant's saved observer URL, through the egress-guarded client (CWE-918) |
| `internal/server/oidc_ask.go:199` | an address the operator's provider publishes over https (CWE-918) |
| `internal/server/oidc_provider.go:245` | the operator's configured issuer and the addresses it publishes over https (CWE-918) |
| `internal/server/pam_gateway_aws_served_test.go:108` | the test-owned loopback tunnel (CWE-918) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:66` | test calls the cluster its runner named (CWE-918) |
| `internal/server/pam_gateway_kubernetes_kind_test.go:72` | test calls the cluster its runner named (CWE-918) |
| `internal/server/rekor.go:193` | the operator's configured log endpoint (CWE-918) |
| `internal/server/rekor.go:200` | the operator's configured log endpoint, through the guarded client (CWE-918) |
| `internal/server/rekor.go:275` | checked above to be an entry of the configured log endpoint (CWE-918) |
| `internal/server/rekor.go:280` | an entry of the configured log endpoint, through the guarded client (CWE-918) |
| `internal/server/response_integrations.go:155` | the operator's configured integration endpoint, through the egress-guarded client (CWE-918) |
| `internal/server/secret_integrations_aws_sts_test.go:122` | the test's own loopback server (CWE-918) |
| `internal/server/secret_integrations_aws_sts_test.go:126` | the test's own loopback server (CWE-918) |
| `internal/server/secret_render_served_test.go:134` | the test application or the lab nginx on loopback (CWE-918) |
| `internal/server/secret_render_served_test.go:136` | the test application or the lab nginx on loopback (CWE-918) |
| `internal/server/secrets_served_test.go:279` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `internal/server/secrets_served_test.go:292` | the harness's own loopback httptest server; the test chooses the path (CWE-918) |
| `internal/server/spire_jwt_authorities_container_test.go:246` | test calls its own served harness (CWE-918) |
| `internal/server/v2nd25_aws_iam_audience_replay_served_test.go:99` | test-only re-signing inside a local httptest handler; this request is never sent (CWE-918) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:175` | test calls the cluster its runner named (CWE-918) |
| `internal/server/vault_dynamic_credentials_cloud_test.go:181` | test calls the cluster its runner named (CWE-918) |
| `tools/dodcensus/proof/launched.go:1928` | developer tool calling the endpoint it was pointed at (CWE-918) |

### G705 — CWE-79 Cross-site scripting (taint) (47 sites)

| Location | Reason |
|---|---|
| `ee/provider/reports.go:112` | the exact signed JSON report, sent as an application/json attachment that is never rendered as HTML (CWE-79) |
| `internal/agent/accessgateway/webconsole_cookie_mask_test.go:68` | a test console that echoes its request, served as text/plain (CWE-79) |
| `internal/agent/relay/plugin_redaction_c0261_test.go:27` | test appliance reflecting fixed fixture values (CWE-79) |
| `internal/ca/letsencrypt/acmefake/acmefake.go:444` | test-support package compiled only into test binaries (CWE-79) |
| `internal/ca/letsencrypt/acmefake/acmefake.go:629` | test-support package compiled only into test binaries (CWE-79) |
| `internal/connector/fortigate/fortigatetest/fortigatetest.go:296` | test-support package compiled only into test binaries (CWE-79) |
| `internal/connector/fortigate/fortigatetest/fortigatetest.go:357` | test-support package compiled only into test binaries (CWE-79) |
| `internal/connector/paloalto/paloaltotest/paloaltotest.go:1311` | XML for a program, in a stand-in for tests (CWE-79) |
| `internal/dns/akamai/akamai_test.go:139` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/dns/route53/r53test/r53test.go:180` | a stand-in answers the test's own client with XML (CWE-79) |
| `internal/dynsecret/access_test.go:83` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/access_test.go:91` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_honeytoken_trail_queue_test.go:88` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_honeytoken_trail_queue_test.go:102` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:52` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:73` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:80` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:95` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:110` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_cutoff_test.go:123` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_test.go:54` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_test.go:67` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/dynsecret/aws_sts_deny_test.go:111` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/operator/reconcile_test.go:347` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/secretstore/access.go:86` | the secret read API returns the secret by contract; served as octet-stream with nosniff, never an HTML context (CWE-79) |
| `internal/secretstore/access.go:97` | fixed-shape JSON carrying only an integer version, served as application/json with nosniff (CWE-79) |
| `internal/secretstore/access.go:113` | fixed-shape JSON carrying only an integer version, served as application/json with nosniff (CWE-79) |
| `internal/server/aws_honeytoken_trail_queue_served_test.go:56` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/aws_honeytoken_trail_queue_served_test.go:65` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/dynamic_secret_access_served_test.go:62` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/server/large_answers.go:99` | passes on the handler's answer unchanged; only declared JSON, CSV, scripts, styles and images are ever held back (CWE-79) |
| `internal/server/secrets_sync_served_test.go:1147` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/server/secrets_sync_served_test.go:1218` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/server/secrets_sync_served_test.go:1328` | test writes fixture bytes to its own recorder/local server (CWE-79) |
| `internal/server/sts_deny_credential_served_test.go:73` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_credential_served_test.go:100` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_credential_served_test.go:108` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_credential_served_test.go:114` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:50` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:59` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:80` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:88` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:101` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_deny_cutoff_served_test.go:105` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/sts_role_chaining_served_test.go:81` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/v2nd25_aws_iam_audience_replay_served_test.go:149` | test writes fixture bytes to its own local server (CWE-79) |
| `internal/server/v2nd25_aws_iam_audience_replay_served_test.go:154` | test writes fixture bytes to its own local server (CWE-79) |

### G709 — CWE-502 Deserialization of untrusted data (taint) (3 sites)

| Location | Reason |
|---|---|
| `internal/connector/paloalto/paloaltotest/paloaltotest.go:962` | a fixed structure, in a stand-in for tests (CWE-502) |
| `internal/connector/paloalto/paloaltotest/paloaltotest.go:1186` | test double: the op command decodes into a fixed struct, and encoding/xml resolves no external entities (CWE-502) |
| `internal/connector/paloalto/paloaltotest/tree.go:146` | read token by token, in a stand-in for tests (CWE-502) |

### G710 — CWE-601 Open redirect (taint) (9 sites)

| Location | Reason |
|---|---|
| `clients/sdk/go/trstctl/workloads_test.go:300` | the test's own redirect to its own server; the SDK must refuse to follow it (CWE-601) |
| `ee/enterpriseauth/auth_saml_served_test.go:293` | test IdP redirects to the SP's own SLO URL read from its metadata (CWE-601) |
| `ee/enterpriseauth/auth_saml_served_test.go:374` | test IdP redirects to the ACS it read from the SP's own metadata (CWE-601) |
| `ee/enterpriseauth/oidc_fixture_test.go:48` | test redirect within its own local server (CWE-601) |
| `internal/secretscan/repository_credential_test.go:59` | the test's own redirect to its second stand-in host; the clone must not carry the credential there (CWE-601) |
| `internal/secretscan/validity/providers_test.go:311` | the stand-in redirects on purpose to prove a check never follows (CWE-601) |
| `internal/server/auth_served_test.go:65` | test redirect within its own local server (CWE-601) |
| `internal/server/oidc_provider_test.go:89` | test redirect within its own local server (CWE-601) |
| `internal/server/sign_in_check_served_test.go:98` | test redirect within its own local server (CWE-601) |

