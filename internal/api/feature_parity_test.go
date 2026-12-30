// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"strings"
	"testing"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/featureparity"
	succapi "trstctl.com/trstctl/internal/succession/api"
)

func TestFeatureParityMapsCatalogRowsToOpenAPIOperations(t *testing.T) {
	operations := featureParityOperationIDs(t)

	for _, item := range loadFeatureParityCatalog(t).Items {
		if len(item.APISurface) == 0 && strings.TrimSpace(item.APINA) == "" {
			t.Errorf("%s (%s) has no api_surface operations and no api_na reason", item.FeatureID, item.Feature)
		}
		if len(item.APISurface) > 0 && strings.TrimSpace(item.APINA) != "" {
			t.Errorf("%s (%s) declares both api_surface and api_na", item.FeatureID, item.Feature)
		}
		for _, opID := range item.APISurface {
			if strings.TrimSpace(opID) == "" {
				t.Errorf("%s (%s) has a blank api_surface operation", item.FeatureID, item.Feature)
				continue
			}
			if !operations[opID] {
				t.Errorf("%s (%s) references missing OpenAPI operationId %q", item.FeatureID, item.Feature, opID)
			}
		}
	}
}

func TestEveryOpenAPIOperationMapsToFeature(t *testing.T) {
	operations := featureParityOperationIDs(t)
	mapped := map[string][]string{}
	for _, item := range loadFeatureParityCatalog(t).Items {
		for _, opID := range item.APISurface {
			opID = strings.TrimSpace(opID)
			if opID == "" {
				continue
			}
			mapped[opID] = append(mapped[opID], item.FeatureID)
		}
	}
	for opID := range operations {
		if len(mapped[opID]) == 0 {
			t.Errorf("OpenAPI operationId %q is served but not mapped to a feature catalog row", opID)
		}
	}
}

// The static OpenAPI fixture covers the base API. Core PCAS and AGID attach
// through the same route seam as the served runtime, so include their registered
// operations when checking the feature contract in both directions.
func featureParityOperationIDs(t *testing.T) map[string]bool {
	t.Helper()
	operations := openAPIOperationIDs(t, fetchSpec(t))
	for _, route := range succapi.Routes(nil) {
		if operations[route.OperationID] {
			t.Fatalf("duplicate attached OpenAPI operationId %q", route.OperationID)
		}
		operations[route.OperationID] = true
	}
	for _, route := range agidapi.Routes(nil) {
		if operations[route.OperationID] {
			t.Fatalf("duplicate attached OpenAPI operationId %q", route.OperationID)
		}
		operations[route.OperationID] = true
	}
	return operations
}

func loadFeatureParityCatalog(t *testing.T) featureparity.Catalog {
	t.Helper()
	catalog, err := featureparity.Load()
	if err != nil {
		t.Fatalf("load feature parity catalog: %v", err)
	}
	return catalog
}

func openAPIOperationIDs(t *testing.T, doc map[string]any) map[string]bool {
	t.Helper()
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI document has no paths object")
	}
	out := map[string]bool{}
	for path, rawPathItem := range paths {
		pathItem, ok := rawPathItem.(map[string]any)
		if !ok {
			t.Fatalf("OpenAPI path %s is not an object", path)
		}
		for method, rawOp := range pathItem {
			op, ok := rawOp.(map[string]any)
			if !ok {
				t.Fatalf("OpenAPI %s %s is not an operation object", strings.ToUpper(method), path)
			}
			opID, ok := op["operationId"].(string)
			if !ok || strings.TrimSpace(opID) == "" {
				t.Fatalf("OpenAPI %s %s has no operationId", strings.ToUpper(method), path)
			}
			if out[opID] {
				t.Fatalf("OpenAPI operationId %q is duplicated", opID)
			}
			out[opID] = true
		}
	}
	// The discovery coverage surface raised this to 298; the ACME external
	// account binding operator surface (B4: list, disable, enable) raised it to
	// 301 and is mapped onto F5 in the same change; the agent job ledger's
	// operations surface (A1) raised it to 302 and is mapped onto F3; the AD CS
	// certificate template posture read (F1) raised it to 303 and is mapped
	// onto the discovery/posture feature row in the same change; the per-issuer
	// capability matrix (R2) raised it to 304 and is mapped onto the issuer
	// feature rows in the same change; the upstream authorization staleness
	// read (B7) raised it to 305 and is mapped onto the DNS-01 feature row,
	// because it answers "can this deployment still validate" for the same
	// provider configs that row already covers; D2's observed endpoint identity
	// raised it to 306 and is mapped onto F7, the deployment-connector row
	// whose delivery receipts it is the missing half of.
	// M2's crypto readiness raised it to 315 and is mapped onto the same graph
	// row as blast radius and reachability: it is the trust graph answering a
	// different question over the same edges — not who is reachable from a
	// node, but who depends on the crypto a node exhibits.
	// The count is a deliberate ratchet: every new operation must be mapped to
	// a feature-catalog row in the same change.
	// I2's ownership import, its conflict queue, and the CMDB reconcile schedule
	// raised it to 319, all mapped onto the owners feature row: they are that
	// row's data-quality half — where an ownership claim came from, and where two
	// sources disagree. There is deliberately no CMDB *write* operation.
	// I3's five issuance-request lifecycle operations raised it to 324. They map
	// onto the certificates feature row: a request IS the front half of
	// issuance, and giving it its own row would let the request queue look
	// covered while issuance itself regressed.
	// I5's two read-only MDM correlation operations raised it to 326, mapped onto
	// the certificates row: a device's enrollment trace is that row's "did the
	// certificate actually reach the endpoint" half. There is deliberately no
	// MDM write operation.
	// A5's five staged-upgrade operations raised it to 331, mapped onto the
	// agents feature row: a rollout is fleet operation, not a separate product.
	// AUD-14's brand route raised it to 332, mapped onto the platform row: it is
	// how a provider's white-label reaches a customer's screen at all.
	// I2 conflict resolution raised it to 333: the queue was read-only until now.
	// I5's two poll-schedule operations raised it to 335: the correlation
	// surface gained its producer.
	// I3's two intake-schedule operations raised it to 337: tickets became a
	// first-class request origin.
	// B6's seven edge-delegation operations raised it to 344: the constrained
	// edge sub-CA became a served surface — opt-in, attested mint, revocation,
	// and reconciliation of what the no-path host issued.
	// F4's two AD CS certificate-database operations raised it to 346: ingesting
	// certutil rows a domain-joined relay collected, and serving the per-CA
	// lifecycle breakdown issuance alone cannot show.
	// AUD-97's outbox reconciliation recovery read raised it to 347: the
	// Incidents workspace now exposes the tenant-scoped, payload-free evidence
	// for a startup command collision without rebinding the historical key.
	// AUD-77's immutable approval-request list and exact approve/deny endpoints
	// raise it to 350: the approval inbox now reads requests instead of inventing
	// them from inventory state, and every decision binds request ID plus intent
	// digest. Denial closes only the request; it never mutates the target.
	// AUD-28's segment declaration raises it to 351: network and SSH sources now
	// bind a served, event-sourced denominator before a relay can execute them.
	// AUD-38's CRL/OCSP observation read raises it to 352 and maps it onto F47,
	// the revocation infrastructure whose real client-facing health it proves.
	// AUD-40's six durable CA-migration run operations raise it to 358 and map
	// onto F48: they execute the trust-distribute, exact-authority reissue,
	// live-verify, pause/resume, and newest-first rollback half of CA hierarchy
	// management rather than merely describing a rollout.
	// AUD-44's attestOwner plus ownership-exception list/grant/revoke operations
	// raise it to 362 and make the owner application model lifecycle authority.
	// AUD-36's semantic AD CS drift history read raises it to 363 and maps onto
	// discovery: it is the consecutive-sweep history behind F1 posture, not a
	// parallel inventory surface.
	// AUD-39's signed per-segment/per-issuer CRL/OCSP cache read raises it to 364
	// and maps onto F47 beside endpoint health: the former asks whether an
	// upstream is healthy; this one asks whether isolated clients have a fresh
	// validated local copy.
	// AUD-49 adds exact signed endpoint-result readback, an authorized redacted
	// support addendum, and the prove-fixed mutation. AUD-53 raises the ratchet to
	// 370 with the public-only audit verification-key bootstrap. AUD-65 adds the
	// graph-bound readiness action and signed multi-format export, raising it to
	// 372; both map beside graphCryptoReadiness because they complete that same
	// CBOM/graph workflow rather than creating a parallel product feature. The
	// request prepare and evidence-backed completion operations close I3's
	// approved-to-issued bridge, raising the ratchet to 374. Asset-specific,
	// attributed ownership assignment raises it to 375 and maps beside the
	// existing ownership-attribution and attestation governance surface. The
	// read-only effective notification-route preview raises it to 376. The
	// shared typed discovery capability catalog raises it to 377 and maps beside
	// F2 so a backend field cannot quietly outrun the console contract. The
	// state-free server plan preview raises it to 378 and prevents the browser
	// from inventing segment, exclusion, relay, or capacity decisions. The
	// saved-source preflight raises it to 379 and keeps manual and scheduled run
	// admission aligned with the same current relay-readiness answer. The safe,
	// tenant-scoped Transit key metadata list raises it to 380 so the console
	// never has to guess whether an operation-compatible key already exists. The
	// sanitized current-caller capability projection raises it to 381 and maps to
	// F8 because it turns the same route RBAC registry into honest UI action state.
	// The server-authoritative Discovery retry raises it to 382 and maps to F2.
	// The effect-free agent enrollment preview raises it to 383 and maps to F3;
	// unlike the mint route, it creates no token, event, job, or idempotency row.
	// The effect-free issuance-request preview raises it to 384 and maps to F4;
	// request admission calls the same tenant/profile/CSR rule, so review cannot
	// promise a request the mutation would reject or normalize differently.
	// F5's effect-free ACME operator plan raises it to 385 and joins the mounted
	// responder, tenant binding, issuing profile, EAB admission, activation gate,
	// and recovery guidance before the console offers an execution step.
	// F48's effect-free CA ceremony preview raises it to 386 and binds the
	// console's trust-change review to the same exact ceremony request the
	// signer-backed mutation later consumes.
	// F48's effect-free CA rotation preview raises it to 387 and proves both
	// authorities pass the mutation's eligibility rules before confirmation.
	// F53's effect-free profile recovery preview and append-only restore raise it
	// to 389 and expose the full recovery boundary to API clients.
	// F59's effect-free, version-bound identity lifecycle preview raises it to 390.
	// F9's effect-free audit collector-feed preview raises it to 391.
	// F26's secret-free custody plan and effect-free generation preview raise it
	// to 393 and map to the existing HSM integration row.
	// F55's authenticated, effect-free CMP runtime qualification raises it to
	// 394 and maps to the existing CMP server row without replacing the stock
	// client p10cr interoperability proof. F56's three effect-free MDM policy
	// and rotation previews raise it to 397 and map to the existing F56 row.
	// F52's effect-free CBOM scan preview raises it to 398 and maps to the
	// existing cryptographic-observability row.
	// F24's effect-free SPIFFE Workload API qualification raises it to 399.
	// F25's exact, effect-free JIT credential preview raises it to 400.
	// F43's exact, effect-free SSH host/user certificate preview and idempotent
	// issue route raise it to 402. F69's effect-free DNS provider review, real
	// probe, sanitized history, and cleanup recovery routes raise it to 406.
	// F6's effect-free lifecycle automation plan raises it to 407, and F51's
	// effect-free timestamp-authority qualification posture raises it to 408.
	// F30 adds an effect-free attested-SVID preview; execution remains separate.
	// F61 adds a permission-gated, effect-free broker preview to the same feature.
	// F61 adds independent durable history list/detail reads, not new mutations.
	// F45 adds an exact, effect-free attested SSH user-certificate preview.
	// F37 adds an exact, effect-free connector secret-rotation preview.
	// F63 adds the exact, effect-free native secret-create preview. F64 adds the
	// exact, effect-free, value-free developer secret access plan.
	// F58 adds the exact, effect-free machine-login method plan; credential
	// verification remains the separate idempotent login mutation.
	// F60 adds the value-free, effect-free one-time-share plan.
	// F38 adds the caller-attenuated, effect-free ephemeral API-key plan.
	// F39 adds the effect-free, configuration-bound secret-scan review.
	// F65 adds the configured-provider catalog and effect-free lease preview;
	// the lifecycle mutation/read operations were already in the contract.
	// F66 adds complete key-version history and effect-free Transit/KMIP posture.
	// F68 adds an exact secret-sync preview, then F50 adds managed-key and keyless
	// code-signing previews brought the served contract to 428 operations. F34's
	// exact, effect-free online emergency issuance preview raises it to 429. F29's
	// exact, effect-free unsaved routing-policy review raises it to 430. F62's
	// exact report-schedule preview plus pause and resume recovery operations raise
	// F79's subject-erasure and retention reviews raise it to 435. F6's exact,
	// effect-free endpoint-binding review raises it to 436, and the served
	// profile-edit approval review surface (DP2-057) to 439.
	// The asynchronous first-certificate result adds one read operation,
	// mapped to F4 alongside the issuance transition it observes.
	// Exact identity deployment evidence adds getIdentityDeploymentEvidence,
	// mapped to F7 alongside connector deployment and live verification.
	// Includes the bounded, audited recovery of an exhausted first issuance.
	// F68's durable secret-sync delivery receipt adds one read-only operation.
	// The requester-visible issuer roster adds one read-only operation to F33.
	// Four F39 decoy-credential lifecycle operations extend exposure detection.
	// F26 adds durable managed-key inventory and exact provider/handle recovery.
	// F62 adds four signed scheduled-report run, artifact and recovery operations.
	// Exact host containment adds a read-only review and a separately
	// authorized stop command to the deployment-connector journey.
	// One reviewed key-compromise command adds preview, execution, and separate
	// CA/host status readback to the same revocation and connector journey.
	// F48 adds one reasoned terminal CA ceremony cancellation operation.
	// Exact enrolled-controller cert-manager request provenance adds one read.
	// An exact, tenant-scoped issuance-request read makes older decisions usable
	// after they leave the recent list; F33 owns the added operation.
	// F2 adds one exact discovery schedule read and three event-sourced lifecycle controls.
	// F34 adds bounded and exact signed-issue and CA-result recovery after lost responses.
	// F48 adds tenant-bound existing-CA CSR preparation and exact readback.
	// The key-compromise command adds one effect retry so a failed host
	// containment or dead-lettered CA publication recovers on the same command.
	// Secret sync adds one reconcile operation for a lost receiver result.
	// A69 adds one deterministic ring placement operation beside the per-agent one.
	// B4-8 adds the renewal resume after an operator rollback.
	// A87's runCMDBReconcileNow raised it to 514, mapped onto the owners row.
	// A95's five provider-access operations raised it to 519, mapped onto the access row.
	// eMudhra Part 4's distrusted-root removal raised it to 520, mapped onto the discovery row.
	// A100's NHI posture automation plan raised it to 521, mapped onto the credential-risk row.
	// A101's stale NHI handoff raised it to 522, mapped onto the same row.
	// A102's exposure reachability probe raised it to 523, mapped onto the same row.
	// A106's finding resolution raised it to 524, mapped onto the discovery row.
	// A110's KRL adoption raised it to 525, mapped onto the SSH CA row.
	// A109's KRL receipts raised it to 526, mapped onto the SSH CA row.
	// A111's PKI-secret leaf recovery raised it to 527, mapped onto F67.
	// The tenant's control-plane key generation switch (read and change, owner
	// decision 2026-10-24) raised it to 529, mapped onto F4.
	// The on-demand revocation endpoint probe raised it to 530, mapped onto the
	// revocation center row.
	// A128's CA key revocation raised it to 531, and its CA key import offer
	// and import to 533, mapped onto F48.
	// A129's tenant key-domain rotation raised it to 534, mapped onto F40.
	// A131's certificate key-attestation evidence raised it to 535, mapped onto
	// the certificate inventory row.
	// A138's multi-cluster TrustBundle rollouts (start, list, get, pause,
	// resume) raised it to 540, mapped onto F4.
	// A147's continuous audit anchoring status raised it to 541, mapped onto
	// the audit row.
	// A145's TSA certificate list, rotation and revocation raised it to 544,
	// mapped onto F51.
	// A178's validity-readiness report and its export raised it to 546,
	// mapped onto the F6 lifecycle automation row.
	// A179's certificate assurance record raised it to 547, mapped onto the
	// certificate inventory row.
	// A180's external observers (register, list, update) and observations
	// (record, list) raised it to 552, mapped onto the endpoint verification row.
	// A185's cryptographic risk report and its export raised it to 554, mapped
	// onto the CBOM and cryptographic observability row.
	// A187's customer assurance report and the report signing key raised it to
	// 556, mapped onto the compliance reporting row.
	// A191's agent role grant raised it to 557, mapped onto the agent row.
	// A195's leaf evaluation raised it to 558, mapped onto the CA hierarchy row.
	// A197's KMIP client registrations raised it to 562, mapped onto the
	// Transit/KMIP row; A198's deployment KEK status and rotation to 564, on
	// the platform custody row.
	// A205's SPIRE JWT key publication and listing raised it to 566, mapped
	// onto the SPIFFE Workload API row.
	// A206's report legal hold and release raised it to 568, mapped onto the
	// compliance reporting row.
	// A207's tenant custom role define and delete raised it to 570, mapped onto
	// the access row.
	// A208's archive legal hold place, release and list raised it to 573,
	// mapped onto the compliance reporting row.
	// A209's managed CA leaf recovery raised it to 574, mapped onto the PKI
	// secrets row beside the PKI-secret leaf recovery.
	// A210's recovery check request and read raised it to 576, on the
	// deployment connectors row beside containment.
	// A212's coverage candidates raised it to 577, on the discovery row.
	// A214's verification address suggestions and confirmation raised it to
	// 579, on the deployment connectors row.
	// A215's certificate byte recovery raised it to 580, on the PKI secrets
	// row beside the historical leaf recoveries.
	// A224 adds the certificate export binding/queue/receipt routes.
	// A225 adds list and removal for named ticket-intake schedules.
	// A226 adds preview, approval request, start, list and exact read for SSH fleet jobs.
	// A162 adds the relay certutil read of a CA database.
	// A163 adds revoking a rogue certificate at its issuer.
	// A167 adds validating exposed endpoints against the cloud's network paths.
	// A170/A171 add revoking an OAuth grant and blocking its app at the provider.
	// Q3 adds the signed CycloneDX CBOM export.
	// G1 adds the graph path and who-can-reach queries.
	// Q6 adds registering, listing, reading and retiring decoy secrets, and
	// planting, listing and retiring decoy database logins.
	// Q4 adds the one-call revoke of an agent identity.
	// Q1 adds generating an access review from the graph or stale attestations.
	// X6 adds importing a CycloneDX CBOM.
	// P9 adds reading a code-signing key's certificate chain and getting a CSR it signed.
	// P6's native GitHub scan webhook raised it to 620, and moving a leaked
	// secret into the store to 621.
	// A235 adds the secrets workspace: creating, listing and showing projects,
	// adding environments, and granting and revoking members (627).
	// A236 adds previewing and applying an environment promotion (629) and a
	// folder restore (631). A237 adds scoped syncs: define, list, show, remove,
	// preview and apply (637), and switching one to auto (638). A238 adds
	// reporting and listing secret deliveries (640). A243 adds migration runs:
	// assess, list, show, stage, permissions, cutover, reissue, rollback (648).
	// A244 adds the change impact of a target and of a profile (650) and the
	// application view of a certificate (651). A245 adds the operations ledger
	// (652), the revocation report (653) and one operation's chain (654). A246
	// adds the operations dashboard (655). A247 adds rehearsals: save, list,
	// show and revise a scenario, start and list its runs, show a run (662).
	// A248 adds planning, applying and drafting a reviewed change set (665).
	// A251 adds access bundles, their grants, effective authority and runs (676),
	// then activity search and its export (678). A252 adds the on-demand
	// evidence report (679). A255 adds a gateway session's recording index
	// and its verification (714), then playing back, exporting and holding a
	// recording and terminating a session (719). A258 adds checking a
	// brokered account's credential now, access templates and emergency
	// access (730). A259 adds browser terminals: open, read, type, resize and
	// close (735), then the database console's run (736). A260 adds privileged
	// account discovery's sources list, save and delete, its run, its runs list
	// and read, and its staged accounts (743), then requesting and applying an
	// import, dismissing a staged account and the imported accounts (747).
	// A261 adds vaulted-account check-outs: request, reveal, check in, list
	// and read (760); A264 adds four reviewed cloud change operations (764).
	// A267 adds four native host-inventory operations (768), then four
	// reviewed dependent-rotation and retained-evidence operations (787).
	// A269 adds the recording index search (788). A272 adds the break-glass
	// emergency check-out (789). A274 adds the recorded sign-ins (790). A275
	// adds the recording search (791). A276 adds the account flags (795) and
	// the signed review result (796). A278 adds the gateway pools (799).
	// A162-L5 adds the revocations waiting on an AD CS relay (800). Q1-L2
	// adds the retry of a failed review revocation (801). N5-L3 adds the
	// workload JWT key list and rotation (803). A171-L1 adds the unblock of
	// an OAuth app at the provider (804). A235-L3 adds the secrets project
	// and environment renames (806). A237-L3 adds the scoped sync
	// replacement (807). A238-L7 adds a machine session ending itself (808).
	// A239-L5 adds a TOTP provider's seed replacement (809). A246-L1 adds the
	// upgrade preflight (810). A259-L4 adds a browser Kubernetes session's
	// pods list (811). AUD-O1 adds running the weak-key audit now (812).
	// N1-L1 adds listing and resuming held external CA issuances (814).
	// N1-L2 adds listing an AD CS CA's pending requests (815).
	// N9-L2 adds asking for, running and listing MDM check-in waves (818).
	// P3-L1 adds planning canary-first migration cohorts (819).
	// P9-L1 adds attaching a code-signing key's certificate chain (820).
	// P9-L2 adds a signing operation's Rekor bundle (821).
	// Q6-O1 adds listing and retiring decoy files (823).
	// Q6-O2 adds registering, listing and retiring Kubernetes token decoys
	// and their clusters' audit events (827).
	// OD-8 adds listing, granting and revoking an authority's SPIRE upstream
	// standing approvals (830). OD-9 adds listing, granting and revoking an
	// access bundle's standing approvals for its delegated accounts (833).
	// A236-L4 adds listDeletedSecrets, restoreDeletedSecret and
	// purgeDeletedSecret (836). M3-L4 adds replaceCloudAccessKey (837).
	// M4-L3 adds introspectWorkloadToken (838). A235-L4 adds
	// explainSecretProjectMemberAccess (839). A244-L3 adds
	// listIdentityApplicationApprovals and listIdentityApplicationAlerts (841).
	// N0025 adds revokeSPIFFEUpstreamJWTKey (842).
	// C0471 adds listSlackLinks and removeSlackLink (844).
	// C0104 adds trimTransitKey and deleteTransitKey (846).
	// M0084 adds getACMECAAPolicy and putACMECAAPolicy (848).
	// C0463 adds listSSHKRLAdoptions, getSSHKRLAdoption and resetSSHKRLAdoption (851).
	// C0374 adds detachCodeSigningKeyCertificate (852).
	// The code-signing key list, disable and enable add three more, withdrawing an approval request one, and getting a key's certificate from a CA one.
	// C0385 adds the three TPM quote challenge operations (855).
	// The tenant single-operator setting adds getSingleOperator and putSingleOperator (857).
	// The tenant provider permissions add getProviderPermissions and putProviderPermissions (859).
	// The governed release of uncertain deliveries adds listUncertainDeliveries and releaseUncertainDelivery (861).
	// The local sign-in passphrase change adds changeLocalPassphrase (862).
	// The tenant setup checklist, organization name, completion and key backup receipt add four operations.
	// The tenant local sign-in policy adds its read and update operations.
	// Certificate inventory adds one exact, tenant-scoped fingerprint lookup.
	// The selected public inventory export adds one read-only operation.
	// The application view adds a membership decision, a scoped recheck and a signed report.
	// Pin both method and path so an unrelated operation cannot replace one.
	for _, want := range []struct{ method, path, id string }{
		{"get", "/api/v1/ownership/expiry-coverage", "getExpiryCoverage"},
		{"put", "/api/v1/ownership/expiry-coverage", "changeExpiryCoverage"},
		{"post", "/api/v1/notifications/{id}/accept", "acceptExpiryNotice"},
		{"post", "/api/v1/notifications/{id}/handoff", "handOffExpiryNotice"},
		{"post", "/api/v1/notifications/{id}/resolve", "resolveExpiryNotice"},
		{"post", "/api/v1/connectors/deliveries/{id}/retry", "retryHostDelivery"},
		{"post", "/api/v1/identities/{id}/application/backends", "reviewApplicationBackends"},
		{"post", "/api/v1/identities/{id}/application/backends/verify", "verifyApplicationBackends"},
		{"get", "/api/v1/identities/{id}/application/cbom", "exportApplicationCBOM"},
		{"get", "/api/v1/cbom/application", "getApplicationEstate"},
		{"post", "/api/v1/cbom/application/compare", "compareApplicationEstate"},
		{"post", "/api/v1/cbom/application/reviews", "reviewApplicationCatalog"},
		{"post", "/api/v1/cbom/application/tickets", "syncApplicationTicket"},
		{"get", "/api/v1/cbom/application/tickets", "getApplicationTicketSync"},
		{"get", "/api/v1/cbom/application/export", "exportApplicationCoverage"},
	} {
		item, _ := paths[want.path].(map[string]any)
		op, _ := item[want.method].(map[string]any)
		if op["operationId"] != want.id {
			t.Fatalf("OpenAPI %s %s = %v, want %s", want.method, want.path, op["operationId"], want.id)
		}
	}
	// Listing the ServiceNow and Jira tickets and closing one make 936, trying the
	// retirement of a rotation again 937, and checking an external CA 938. Five for the
	// agents of the broker and testing a trust source make 944.
	// The four Workload API identity routes make 948. Handing sites over and listing the
	// handed-over ones make 950, ending a provider's work session 951. Taking certificates
	// back, revoking a serial of a private CA and refusing a proposed rule make 954. Taking a
	// handed-over site back makes 955. A person's own access keys and the organization's rule
	// for them make 960. Taking services of a CA compromise run back, revoking what it
	// replaced and removing the anchors of the CA make 963. Reading every change of a
	// provider's work session makes 964. Asking a CA for a renewal window now makes 965.
	// Listing, putting back and handing over changed host files make 968. Making and
	// exchanging a code-signing key make 970. Reading how the installation is governed and
	// trying a rule on past requests make 972. Deleting a discovery source, and listing and
	// removing what was written into accounts, make 976. Listing, opening, showing and closing
	// an incident of compromise make 980, listing the reconciled offline emergency certificates
	// 981 and publishing the last revocation list of a CA 982. Reading a tenant's DNS names
	// and asking for one more make 984. The estate routes make 1002. Marking a reconciled
	// emergency certificate as to be revoked makes 1003. The estate's fetch list, its
	// confirmation and the preview of a card make 1006. Reading, saving, switching on and
	// switching off a tenant's recorded sign-in make 1010. The ServiceNow sync makes 1022,
	// the cases for privileged access 1039, listing and revoking what is left of a
	// move to another CA 1041, the recurring access reviews 1057, central policy
	// for several installations 1087, the migration across forests 1107, reading one
	// rule version 1108, ordered rollouts and their runs 1123, reading,
	// setting and testing how the source of a sign-in is asked again 1126, and allowing
	// and withdrawing a software key for one destination 1128.
	// Keys in an appliance's HSM: the support table, the keys and marking one removed 1131.
	// Explicit schedules for Core CBOM collection and AD CS forest reads add two.
	for path, opID := range map[string]string{
		"/api/v1/estate/installations/{id}/schedule": "setEstateInstallationSchedule",
		"/api/v1/adcs-forests/forests/{id}/schedule": "setADCSForestSchedule",
	} {
		item, _ := paths[path].(map[string]any)
		post, _ := item["post"].(map[string]any)
		if post["operationId"] != opID {
			t.Errorf("POST %s operationId = %v, want %s", path, post["operationId"], opID)
		}
	}
	if len(out) != 1133 {
		t.Fatalf("OpenAPI operationIds = %d, want 1133", len(out))
	}
	return out
}
