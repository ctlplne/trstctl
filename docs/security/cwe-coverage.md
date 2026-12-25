<!-- GENERATED FILE — do not edit by hand.
     Regenerate: scripts/ci/gen-cwe-docs.py
     CI verifies freshness with --check. -->

# CWE coverage ledger

Which weakness classes this repository can currently see, which it fixed
with guards, which it accepted with reasons, and which are recorded
not-applicable — so a class with none of the four is visible as the gap,
instead of silently unexamined. The same three-bucket honesty the CBOM
coverage ledger applies to assets, applied to weaknesses.

## Detector-covered classes

| Detector | Classes |
|---|---|
| CodeQL `security-extended` | the broadest CWE query set; push, PR, and weekly |
| gosec (in golangci-lint) | Core and EE Go analysis; pinned integration disables G407, filters generated-file findings and discards internal analyzer logs. Standalone analysis and independent review must account for those limits. Inline waivers are listed below; configured coverage is not current scan proof |
| govulncheck | reachability-aware dependency vulnerabilities |
| gitleaks | committed secrets (CWE-798) |
| Trivy | container image and native-binary CVEs |
| ClusterFuzzLite + TestEveryUntrustedParserIsFuzzed | memory/parsing classes on untrusted input |
| trstctllint (9 analyzers) | architecture classes: tenant scoping (CWE-639-shaped), key material in strings (CWE-316-shaped), SSRF/exec surfaces (CWE-918/CWE-78), certificate-verification bypass (CWE-295), crypto boundary, idempotency, event sourcing, editions fence |
| npm audit surfaces + license audits | console and SDK-generator dependency advisories |

## Fixed with a returning-weakness guard

| CWE | Where | Guard |
|---|---|---|
| CWE-863 | `internal/crypto/intune_challenge.go` | TestIntuneChallengeBindsCompleteCSRIdentity (internal/mdm/challenge/intune_challenge_test.go) |
| CWE-863 | `internal/protocols/acme/device_attest.go` | TestDeviceAttestTPMRequiresCertificateNameBinding and TestDeviceAttestTPMUsesSelectedOrderProfile (internal/protocols/acme/device_attest_internal_test.go) |
| CWE-400 | `internal/agent/k8s/informer.go` | TestListReducesPageSizeUntilSnapshotFits, TestListRestartsSnapshotAfterLaterPageNeedsSmallerLimit, TestListKeepsOtherResourcesWhenOneNeedsMetadataOnlyRead, and TestControllerPostureReportsIssuerInformerFailure (internal/agent/k8s/client_page_bound_test.go) |
| CWE-400 | `internal/notify/email/email.go` | TestSMTPGreetingHonorsCancellation and TestSMTPProductionExchangeAndDataDeadline (internal/notify/email/smtp_deadline_test.go) |
| CWE-863 | `internal/api/endpoint_binding_execution.go` | TestEndpointEnrollmentHonorsIssuanceAuthority (internal/server/endpoint_binding_authority_served_test.go) |
| CWE-367 | `internal/orchestrator/endpoint_binding.go` | TestEndpointEnrollmentHonorsIssuanceAuthority/endpoint_enrollment/identity_changed_during_policy and target_deploy/identity_changed_during_policy (internal/server/endpoint_binding_authority_served_test.go) |
| CWE-494 | `internal/server/bundled_pg.go` | TestBundledPostgresRejectsUnrelatedExtractedCache and TestBundledPostgresAuthenticatedFixtureReachesInitializerAndCleansUp (internal/server/bundled_pg_start_test.go) + TestVerifiedStartAuthenticatesColdArchiveBeforeInit (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-22 | `third_party/embedded-postgres/verified_binary.go` | TestVerifiedExtractionRejectsUnsafePathsLinksAndTypes (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-400 | `third_party/embedded-postgres/verified_binary.go` | TestVerifiedExtractionBoundsHiddenMetadataAndDictionary and TestVerifiedDownloadClosesBodiesAndBoundsResponses (third_party/embedded-postgres/verified_acquisition_test.go) |
| CWE-362 | `third_party/embedded-postgres/verified_binary.go` | TestVerifiedPublicationCrossProcess (third_party/embedded-postgres/verified_acquisition_test.go) + TestVerifiedPreparationConcurrencyUsesDistinctTrees (third_party/embedded-postgres/verified_binary_test.go) |
| CWE-252 | `Makefile` | TestMakeLintStopsOnToolFailure (docs/lint_failure_test.go) |
| CWE-754 | `scripts/ci/ee-lint-ratchet.py` | TestEELintRejectsIncompleteScans and TestMakeLintStopsOnToolFailure/python-deadline-retains-output (docs/lint_failure_test.go) |
| CWE-772 | `scripts/ci/ee-lint-ratchet.py` | TestEELintScannerSupervision (docs/lint_supervision_test.go) |
| CWE-287 | `internal/server/workload_identity.go` | TestServedWorkloadIdentitiesAreTenantIsolated and TestServedEphemeralIdentitiesAndApprovalsAreTenantIsolated (internal/server/workload_identity_tenant_test.go) + TestApprovalBindingDecodesScopedSubjectWithoutChangingAuthority (internal/ephemeral/approval_test.go) |
| CWE-639 | `internal/signing/ownership.go` | TestV5L1TenantAdminBindsUnclaimedSignerHandlesAcrossTenants (internal/server/v5_l1_verify_served_test.go) + TestCR011TenantCAOwnershipSurvivesSignerRestart (internal/signing/ownership_test.go) |
| CWE-863 | `internal/crypto/workload_namespace.go` | TestLeafProfilesCannotMintReservedWorkloadIdentities (internal/crypto/workload_namespace_test.go) + TestRegistrationCannotClaimAutomaticWorkloadNamespace (internal/protocols/spiffe/workload_namespace_test.go) |
| CWE-863 | `internal/crypto/leafca.go` | TestLeafProfileExtraExtensionsCannotOverrideIdentityPolicy (internal/crypto/workload_namespace_test.go) |
| CWE-190 | `internal/crypto/seal/seal.go` | TestSealRefusesOversizedWrappedDEK (internal/crypto/seal/bounds_guard_test.go) |
| CWE-295 | `internal/crypto/mtls/mtls.go` | TestPinnedConfigsEnforcePinOnResumedSessions (internal/crypto/mtls/resumption_pin_test.go) |
| CWE-79 | `internal/secretstore/access.go` | TestAPIResponsesDeclareContentTypeAndNosniff (internal/secretstore/access_headers_test.go) |
| CWE-295 | `tools/trstctllint/tlsverify` | TestTLSVerify fixtures (tools/trstctllint/tlsverify) + the repo-wide linter selftest |
| CWE-693 | `internal/dynsecret/active_directory.go` | TestCR009AdministrativeResetAndProofUseSeparateLockoutRules (internal/dynsecret/active_directory_cr009_test.go) + TestNativeADPreparedResetAfterBadBindCR009 (internal/dynsecret/active_directory_reset_native_lab_test.go) + TestServedADAccountRotationA263 (internal/server/pam_ad_rotation_served_test.go) |
| CWE-362 | `internal/projections/dynamic_secret_lifecycle.go` | TestCR343DistinctKeyRevocationHistoryDoesNotWedgeOtherTenants (internal/projections/dynamic_secret_cr343_test.go) + TestCR343RecoveryChoosesFirstRetainedRevokeIntent (internal/server/cr343_history_served_test.go) + TestCR343RetainedSecondRevokeDoesNotBlockCrossTenantCatchup (internal/server/cr343_history_served_test.go) |

## Accepted / false-positive, by CWE class

| CWE | Waived sites | Register section |
|---|---|---|
| CWE-22 | 1218 | [cwe-register.md](cwe-register.md) |
| CWE-798 | 1017 | [cwe-register.md](cwe-register.md) |
| CWE-190 | 670 | [cwe-register.md](cwe-register.md) |
| CWE-78 | 577 | [cwe-register.md](cwe-register.md) |
| CWE-276 | 321 | [cwe-register.md](cwe-register.md) |
| CWE-? | 105 | [cwe-register.md](cwe-register.md) |
| CWE-918 | 80 | [cwe-register.md](cwe-register.md) |
| CWE-200 | 75 | [cwe-register.md](cwe-register.md) |
| CWE-1004 | 60 | [cwe-register.md](cwe-register.md) |
| CWE-79 | 46 | [cwe-register.md](cwe-register.md) |
| CWE-328 | 42 | [cwe-register.md](cwe-register.md) |
| CWE-338 | 41 | [cwe-register.md](cwe-register.md) |
| CWE-367 | 28 | [cwe-register.md](cwe-register.md) |
| CWE-400 | 25 | [cwe-register.md](cwe-register.md) |
| CWE-88 | 15 | [cwe-register.md](cwe-register.md) |
| CWE-295 | 10 | [cwe-register.md](cwe-register.md) |
| CWE-601 | 8 | [cwe-register.md](cwe-register.md) |
| CWE-118 | 7 | [cwe-register.md](cwe-register.md) |
| CWE-326 | 6 | [cwe-register.md](cwe-register.md) |
| CWE-664 | 4 | [cwe-register.md](cwe-register.md) |
| CWE-502 | 1 | [cwe-register.md](cwe-register.md) |

Every waived site carries its reason inline in source and in the register;
the dominant classes are test fixtures and operator-configured paths, which
is expected for a self-hosted control plane whose operators point it at
their own files and commands.

## Recorded not-applicable / covered by construction

| Class | Reason |
|---|---|
| CWE-120/121/122/787/416/476 (memory corruption) | Go's memory-safe runtime; no cgo in the served binaries. The remaining native surface is the bundled evaluation PostgreSQL binary (scanned by Trivy, external in production) and mlock/madvise syscalls on key buffers (AN-8). |
| CWE-89 (SQL injection) | All SQL goes through pgx parameterized queries; the tenantfilter analyzer additionally requires a tenant_id predicate on repository DML, and raw SQL against read models is rejected by the eventsource analyzer. |
| CWE-798 in production code (hardcoded credentials) | gitleaks scans full history; gosec G101 is clean; secrets ship as []byte via internal/crypto/secret with no string form (AN-8, keymaterial analyzer). |
| CWE-311/319 (missing encryption in transit) | TLS 1.3 minimums in internal/crypto/mtls; the signer speaks over a Unix domain socket or mTLS only (AN-4); plaintext listeners exist only for loopback liveness. |

