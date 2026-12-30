// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/featureparity"
)

func TestFeatureParityMapsCatalogRowsToCLICommands(t *testing.T) {
	commands := cliCommandSet(t)

	for _, item := range loadFeatureParityCatalog(t).Items {
		if len(item.CLISurface) == 0 && strings.TrimSpace(item.CLINA) == "" {
			t.Errorf("%s (%s) has no cli_surface commands and no cli_na reason", item.FeatureID, item.Feature)
		}
		if len(item.CLISurface) > 0 && strings.TrimSpace(item.CLINA) != "" {
			t.Errorf("%s (%s) declares both cli_surface and cli_na", item.FeatureID, item.Feature)
		}
		for _, command := range item.CLISurface {
			if strings.TrimSpace(command) == "" {
				t.Errorf("%s (%s) has a blank cli_surface command", item.FeatureID, item.Feature)
				continue
			}
			if !commands[command] {
				t.Errorf("%s (%s) references missing CLI command %q", item.FeatureID, item.Feature, command)
			}
		}
	}
}

func TestEveryCLICommandMapsToFeature(t *testing.T) {
	commands := cliCommandSet(t)
	mapped := map[string][]string{}
	for _, item := range loadFeatureParityCatalog(t).Items {
		for _, command := range item.CLISurface {
			command = strings.TrimSpace(command)
			if command == "" {
				continue
			}
			mapped[command] = append(mapped[command], item.FeatureID)
		}
	}
	for command := range commands {
		if len(mapped[command]) == 0 {
			t.Errorf("CLI command %q is served but not mapped to a feature catalog row", command)
		}
	}
}

func TestTSAQualificationCommandMapsOnlyToF51(t *testing.T) {
	var owners []string
	for _, item := range loadFeatureParityCatalog(t).Items {
		for _, command := range item.CLISurface {
			if strings.TrimSpace(command) == "protocols tsa qualify" {
				owners = append(owners, item.FeatureID)
			}
		}
	}
	if len(owners) != 1 || owners[0] != "F51" {
		t.Fatalf("protocols tsa qualify owners = %v, want [F51]", owners)
	}
}

func TestACMEDNS01ProviderConfigCommandsExist(t *testing.T) {
	commands := cliCommandSet(t)
	for _, command := range []string{
		"acme dns-01 provider-configs create",
		"acme dns-01 provider-configs list",
		"acme dns-01 provider-configs get",
		"acme dns-01 provider-configs update",
		"acme dns-01 provider-configs delete",
		"acme dns-01 provider-configs qualification preview",
		"acme dns-01 provider-configs qualification run",
		"acme dns-01 provider-configs qualification history",
		"acme dns-01 qualification retry-cleanup",
		"acme dns-01 preflight",
	} {
		if !commands[command] {
			t.Fatalf("missing CLI command %q", command)
		}
	}
}

func TestACMEARIPostureCommandExists(t *testing.T) {
	if !cliCommandSet(t)["acme ari posture"] {
		t.Fatal(`missing CLI command "acme ari posture"`)
	}
}

func TestRevocationCacheCommandExistsAUD39(t *testing.T) {
	if !cliCommandSet(t)["revocation caches"] {
		t.Fatal(`missing CLI command "revocation caches"`)
	}
}

func TestMDMSCEPPolicyCommandsExist(t *testing.T) {
	commands := cliCommandSet(t)
	for _, command := range []string{
		"mdm scep status",
		"mdm scep policies create",
		"mdm scep policies list",
		"mdm scep policies get",
		"mdm scep policies update",
		"mdm scep policies delete",
		"mdm scep policies rotate-challenge",
	} {
		if !commands[command] {
			t.Fatalf("missing CLI command %q", command)
		}
	}
}

func TestCTMonitoringCommandsExist(t *testing.T) {
	commands := cliCommandSet(t)
	for _, command := range []string{
		"discovery ct-monitoring get",
		"discovery ct-monitoring update",
	} {
		if !commands[command] {
			t.Fatalf("missing CLI command %q", command)
		}
	}
}

func TestDriftRemediationCommandsExist(t *testing.T) {
	commands := cliCommandSet(t)
	for _, command := range []string{
		"discovery drift-remediation",
		"discovery drift-remediation decide",
	} {
		if !commands[command] {
			t.Fatalf("missing CLI command %q", command)
		}
	}
}

func loadFeatureParityCatalog(t *testing.T) featureparity.Catalog {
	t.Helper()
	catalog, err := featureparity.Load()
	if err != nil {
		t.Fatalf("load feature parity catalog: %v", err)
	}
	return catalog
}

func cliCommandSet(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, command := range cli.Commands() {
		name := strings.Join(command.Name, " ")
		if out[name] {
			t.Fatalf("CLI command %q is duplicated", name)
		}
		out[name] = true
	}
	// B-1 (`operations bulkheads`), B-5 (`platform system`), B-2 (`ssh fleet`), B-4
	// (`code-signing identities`), B-3 (`migration plan`), and the five AWS
	// workload-identity source commands, the ARI posture read, and the four tenant
	// The discovery coverage command raised this to 308. A1's `operations jobs`
	// and B4's three `acme eab` commands raised it to 312: both epics added served
	// routes whose CLI parity was owed and had gone unpaid, which is precisely the
	// gap this ratchet and TestEveryAPIOperationHasACLICommand exist to catch.
	// F1's `posture adcs` raised it to 313; R2's `issuers capabilities` raised
	// it to 314 and is mapped onto the issuer feature rows; B7's
	// `acme dns-01 upstream-authorizations` raised it to 315 and is mapped onto
	// the DNS-01 feature row, whose provider configs it reports the freshness of;
	// D2's `endpoints verifications` raised it to 316 and is mapped onto F7.
	// M2's `graph crypto-readiness` raised it to 325 and is mapped onto the same
	// graph feature row as blast-radius and reachable: it reads the same edges to
	// answer a different question — not who is reachable from a node, but who
	// depends on the crypto a node exhibits.
	// Like the OpenAPI count, it is a ratchet: a new command must be
	// mapped to a feature row in the same change.
	// I2's `owners import`, `owners ownership-conflicts`, and the two
	// `owners cmdb-schedule` commands raised it to 329, mapped onto the same
	// owners row as the rest of the ownership surface.
	// I3's five original `issuance-requests` commands raised it to 334, mapped onto the
	// same certificates row as the rest of the issuance surface.
	// I5's `mdm devices` and `mdm trace` raised it to 336, on the same
	// certificates row as the rest of the issuance-to-endpoint surface.
	// A5's five `agents upgrade-*` commands raised it to 341, on the same agents
	// row as the rest of the fleet surface.
	// AUD-14's `brand show` raised it to 342.
	// `owners resolve-conflict` raised it to 343.
	// L2's `usage evidence` raised it to 344, on the multi-tenant topology row
	// with the rest of the managed-offering surface.
	// I5's two `mdm poll-schedule` commands raised it to 346, on the same
	// certificates row as the rest of the MDM correlation surface.
	// I3's two `issuance-requests intake-schedule` commands raised it to 348.
	// B6's seven `edge` commands raised it to 355, on the private-CA row: the
	// delegated edge sub-CA is that CA's one bounded exception, not a product.
	// F4's two `adcs ca-database` commands raised it to 357, on the discovery
	// row: ingesting an AD CS CA database is lifecycle visibility, not issuance.
	// AUD-104's `incidents outbox-reconciliation-conflicts list` raises it to
	// 358 and maps the AUD-97 quarantine onto the incident-response row.
	// AUD-77's three `approval-requests` commands raise it to 361 and map the
	// genuine immutable request list plus exact request-ID/digest approve and deny
	// decisions onto the JIT approval-flow feature row. AUD-105 removes the
	// application-secret bulk-import command because that compatibility route is
	// explicitly unavailable, leaving 360 commands. AUD-38's read-only
	// `revocation health` command raises it to 361 and exposes the same signed
	// relay evidence as the API and console. AUD-39's read-only `revocation
	// caches` command raises it to 362 and exposes the signed segment-local cache
	// evidence without moving protocol bytes or upstream locations. AUD-40's six `migrations`
	// start/list/show/pause/resume/rollback commands raise it to 367 and map the
	// complete durable CA-wave control surface onto F48. AUD-118's `discovery
	// segments create` raises it to 368 and closes the prerequisite already
	// served by GUI-F002's createDiscoverySegment API operation. AUD-42's
	// destructive `ca keys retire` raises it to 369 and keeps the signer-gated
	// operation usable from a headless recovery terminal. AUD-44's owner attest
	// plus exception list/grant/revoke commands raise it to 373 and expose the
	// ownership-readiness gate from a headless incident terminal. AUD-49's
	// exact endpoint result, redacted diagnostic addendum, and prove-fixed
	// mutation raise it to 377. AUD-52's audit feed set/list commands raise it
	// to 379 and expose the same standing collector state as the API and console.
	// The parity sweep also closes the already-served AD CS drift read, yielding
	// 380. AUD-53 adds the served verification-key download and the server-free
	// offline verifier, yielding 382. AUD-65 adds graph-bound readiness action
	// creation plus the signed canonical JSON/CSV/NDJSON export, yielding 384.
	// The approved-request prepare and evidence-backed complete commands close
	// I3's missing issuance bridge, yielding 386. The event-backed ownership
	// assignment command raises it to 387 and keeps browser/headless parity. The
	// notification routing-preview read raises it to 388. The shared typed
	// discovery capability contract raises it to 389 so terminal and console
	// operators inspect the same fields, prerequisites, and dispositions. The
	// state-free plan preview raises it to 390 with the same server oracle. The
	// saved-source preflight raises it to 391 so a headless operator gets the
	// same current execution blocker as the source table. The read-only
	// `transit keys list` command raises it to 392 and exposes the same safe key
	// metadata the API and console use for purpose-compatible selection. The
	// authenticated `capabilities list` read raises it to 393 and maps to F8 so
	// headless clients see the same route/RBAC preflight as the console. The
	// first-class Discovery recovery command raises it to 394 and maps to F2. The
	// effect-free agent enrollment preview raises it to 395 and maps to F3.
	// The issuance-request preview raises it to 396 and gives headless operators
	// the same effect-free owner/profile/CSR admission answer as the console.
	// F5's `acme readiness` raises it to 397 so browser and headless operators
	// consume the same tenant-bound, effect-free ACME plan.
	// F48's ceremony and rotation previews raise it to 399 so headless operators
	// get the same effect-free CA trust-change receipts as the console.
	// F53's profile restore preview and append-only recovery raise it to 401.
	// F59's effect-free lifecycle transition preview raises it to 402. F9's
	// headless audit collector-feed preview raises it to 403; the secret-free
	// managed-key custody read and effect-free preview raise it to 405. F55's
	// F56's effect-free create, update, and rotation previews raise it to 409.
	// F52's effect-free CBOM review command raises it to 410.
	// F24's effect-free SPIFFE Workload API qualification raises it to 411.
	// F25's exact, effect-free JIT credential preview raises it to 412.
	// F43's SSH certificate preview and issue commands raise it to 414. F69's
	// effect-free provider review, real probe, sanitized history, and bounded
	// cleanup recovery commands raise it to 418. F6's lifecycle automation-plan
	// read raises it to 419 so headless and browser operators share one oracle.
	// F51's effect-free TSA readiness command raises it to 420.
	// F30's exact, effect-free attested issuance preview raises it to 421.
	// F61 adds the read-only agent-identity preview; issuance remains separate.
	// F61 adds read-only durable history list and certificate detail commands.
	// F45 adds the read-only attested SSH user-certificate preview command.
	// F37 adds the read-only, effect-free secret-rotation preview command.
	// F63 adds the read-only, effect-free native secret-create preview command.
	// F64 adds the read-only, effect-free developer secret-access preview command.
	// F58 adds the read-only machine-login plan command so headless operators
	// use the same review oracle as the console before presenting a credential.
	// F60 adds the value-free one-time-share preview command.
	// F38 adds the read-only, effect-free ephemeral API-key preview command.
	// F39 adds the read-only, effect-free secret-scan preview command.
	// F65 adds the read-only configured-provider catalog and effect-free lease
	// preview commands; issue, read, renew, and revoke were already cataloged.
	// F66 adds read-only complete key-version history plus effect-free sealed
	// restore and KMIP runtime posture, then F68 added the effect-free
	// `secrets syncs preview` command, raising the catalog to 438. F50's managed
	// and keyless effect-free signing previews raised it to 440. F34's
	// effect-free emergency issuance preview raises it to 441. F29's exact,
	// effect-free unsaved routing-policy review raises it to 442. F62's exact
	// F79's subject-erasure and retention reviews raise it to 447. F6's exact,
	// effect-free endpoint-binding review raises it to 448.
	// DP2-057's three `profiles approvals` commands (list, get, approve) raised
	// it to 451, mapped onto the certificate-profile row F53 beside the rest of
	// the profile surface whose governed edits they review.
	// F4's issuance-result read completes asynchronous certificate retrieval.
	// F4's bounded issuance retry and F6's historical deployment evidence
	// complete the headless recovery and post-retirement inspection paths.
	// The requester-visible issuer roster adds one read-only command to F33.
	// The durable secret-sync job read adds one read-only command to F68.
	// F26 adds paginated managed-key inventory and exact key recovery commands.
	// F7's reviewed host-containment preview and submit commands raise it to
	// 475, closing the gap between the served API and the documented CLI path.
	// The compound key-compromise preview, execute, and original-key status
	// commands bring the downloadable client to parity with the served routes.
	// F48 adds the matching reasoned terminal CA ceremony cancellation command.
	// Exact enrolled-controller cert-manager posture adds one read command.
	// F33's exact issuance-request show gives headless operators the same
	// decision and issuance evidence after the recent list rolls over.
	// U6 adds a separate reviewed PAM session request before activation.
	// PCAS first use adds registration, request status, succession, and chain readback.
	// F2 adds one exact discovery schedule read and three event-sourced lifecycle controls.
	// F34 adds matching headless recovery list and exact get commands for issues and CA results.
	// The nine attached Core agent-delegation routes now have matching
	// headless commands; the static API-table parity test cannot see them.
	// PCAS predecessor retirement adds one exact status read and one reviewed
	// quorum-policy write, keeping the attached Core API usable headlessly.
	// PCAS delegation adds signer-confirmed scope readback and two reviewed
	// commands for scope creation and monotonic floor raises.
	// PCAS breadth adds recovery, federation, KEM, issuer and staple operator paths.
	// Recovery preparation and signed public readback add two commands so a
	// custodian can approve the exact isolated-signer key.
	// VDEC's CA-key re-protection queue now has the same headless command as its
	// served mutation; its receipt reports queueing, never deployed completion.
	// The immutable certificate/host/successor plan adds one reviewed command.
	// Effect-free plan preview and exact immutable-plan readback add two commands.
	// VDEC's failed retirement delivery now has an exact-command, one-attempt
	// recovery command; the count grows with its feature-map entry.
	// F48 adds existing-CA CSR preparation and exact readback commands.
	// The key-compromise command adds a --force-guarded effect retry so a failed
	// host containment or dead-lettered CA publication recovers headlessly.
	// Secret sync adds one reconcile command for a lost receiver result.
	// A69 adds one deterministic ring placement command beside the per-agent one.
	// B4-8 adds the renewal resume after an operator rollback.
	// A87's `owners cmdb-schedule run` raised it to 568, mapped onto the owners row.
	// A95's five `provider-access` commands raised it to 573, mapped onto the access row.
	// eMudhra Part 4's `discovery findings remove-distrusted-root` raised it to 574, mapped onto the discovery row.
	// A100's `nhi posture automation` raised it to 575, mapped onto the credential-risk row.
	// A101's `nhi posture stale handoff` raised it to 576, mapped onto the same row.
	// A102's `nhi posture exposure probe` raised it to 577, mapped onto the same row.
	// A106's `discovery findings resolve` raised it to 578, mapped onto the discovery row.
	// A110's `ssh krl adopt` raised it to 579, mapped onto the SSH CA row.
	// A109's `ssh krl receipts` raised it to 580, mapped onto the SSH CA row.
	// A111's `certificates inventory-pki-secret` raised it to 581, mapped onto F67.
	// The tenant's control-plane key generation switch (`tenant key-generation
	// show|set`, owner decision 2026-10-24) raised it to 583, mapped onto F4.
	// The on-demand revocation endpoint probe (`revocation health probe`)
	// raised it to 584, mapped onto the revocation center row.
	// A128's `ca authorities revoke` raised it to 585, and `ca authorities
	// key-offer|wrap-key|import-key` to 588, mapped onto F48.
	// A129's `platform tenant-key-domain rotate` raised it to 589, mapped onto F40.
	// A131's `certificates key-attestation|verify-key-attestation` raised it to
	// 591, mapped onto the certificate inventory row.
	// A138's `kubernetes trust-rollouts start|list|get|pause|resume` raised it
	// to 596, mapped onto F4.
	// A147's `audit anchors` raised it to 597, mapped onto the audit row.
	// A145's `protocols tsa certificates list|rotate|revoke` raised it to 600,
	// mapped onto F51.
	// A150's `agent-delegation attestors register|list` raised it to 602,
	// mapped onto the agent-delegation row.
	// A178's `certificates validity-readiness [export]` raised it to 604.
	// A179's `certificates assurance-record` and its offline
	// `verify-assurance-record` raised it to 606.
	// A180's `observers register|list|update` and `observations record|list`
	// raised it to 611.
	// A181's `agent-delegation issuing-ca get` and `credential status` raised it
	// to 613, mapped onto the agent-delegation row.
	// A185's `reports crypto-risk [export]` raised it to 615, mapped onto the
	// CBOM and cryptographic observability row.
	// A187's `reports assurance`, `compliance report-signing-key` and the
	// offline `compliance report-runs verify` raised it to 618, mapped onto the
	// compliance reporting row.
	// A191's `agents roles grant` raised it to 619, mapped onto the agent row.
	// A195's `ca authorities evaluate-leaf` raised it to 620, mapped onto the
	// CA hierarchy row.
	// A197's `kmip clients list|register|enroll|remove` raised it to 624,
	// mapped onto the Transit/KMIP row; A198's `platform deployment-kek
	// status|rotate` to 626, on the platform custody row.
	// A205's `spiffe upstream-jwt-keys publish|list` raised it to 628, on the
	// SPIFFE Workload API row.
	// A206's `compliance report-runs legal-hold|release-hold` raised it to
	// 630, on the compliance reporting row.
	// A207's `access roles define|delete` raised it to 632, on the access row.
	// A208's `archives legal-holds place|release|list` raised it to 635, on
	// the compliance reporting row.
	// A209's `certificates inventory-managed-ca` raised it to 636, on the PKI
	// secrets row.
	// A210's `connector target recovery-check|recovery-status` raised it to
	// 638, on the deployment connectors row.
	// A212's `discovery coverage candidates` raised it to 639, on the discovery
	// row.
	// A214's `connector target verification-suggestions|
	// confirm-verification-address` raised it to 641, on the deployment
	// connectors row.
	// A215's `certificates recover-der` raised it to 642, on the PKI secrets
	// row.
	// A224 adds three commands for the separate CMDB certificate writer.
	// A225 adds list and removal for named ticket-intake schedules.
	// A226 adds five SSH trust-fleet commands.
	// A162 adds `adcs ca-database collect`.
	// A163 adds `revocation rogue-certificates revoke`.
	// A167 adds `nhi posture exposure attack-paths`.
	// A170/A171 add `discovery findings revoke-oauth-grant` and `block-oauth-app`.
	// G1 adds `graph who-can-reach` and `graph path`.
	// Q6 adds `secrets honeytokens secrets register|list|get|retire` and
	// `secrets honeytokens databases plant|list|retire`.
	// Q4 adds `broker agent-identities revoke`.
	// Q1 adds `access reviews generate`.
	// X6 adds `cbom import`, `cbom scan-source` and `cbom scan-image`.
	// P9 adds `code-signing keys certificate` and `code-signing keys csr`.
	// P6 adds `secrets scans hooks test` and `secrets scans move`.
	// A235 adds `secrets projects create|list|show`, `secrets projects
	// environments add` and `secrets projects members grant|revoke`.
	// A236 adds `secrets projects promote preview|apply` and
	// `secrets projects restore preview|apply`. A237 adds `secrets scoped-syncs
	// define|list|show|remove|preview|apply|mode`. A238 adds `secrets deliveries
	// report|list`. A243 adds `secrets migrate assess|list|show|stage|permissions|
	// cutover|reissue|rollback`. A244 adds `connector target impact`,
	// `profiles impact` and `identities application`. A245 adds `operations
	// ledger`, `operations ledger get` and `identities revocation-report`. A246
	// adds `operations dashboard`. A247 adds `rehearsals scenarios
	// save|list|show|revise`, `rehearsals run` and `rehearsals runs list|show`.
	// A248 adds `changes plan`, `changes apply` and `changes draft`. A251 adds
	// `access bundles list|create|get|update|delete|grant|ungrant`, `access
	// authority` and `access runs create|list|revoke`, then `access activity`,
	// `access activity export` and the `access run` launcher. A252 adds
	// `reports evidence`. A255 adds `access sessions terminate`, `access
	// sessions recording`, `recording-verify`, `recording-frames`,
	// `recording-export`, `recording-hold` and `recording-release`. A257 adds
	// the `access agent` launcher. A258 adds `access targets health-check`,
	// `access templates list|create|get|update|delete` and `access emergency
	// responders|set-responders|open|list|review`. A259 adds `access sessions
	// terminal-open|terminal-output|terminal-input|terminal-resize|
	// terminal-close` and `access sessions query`. A260 adds `access discovery
	// sources list|save|delete`, `access discovery scan`, `access discovery
	// runs list|get` and `access discovery accounts`, then `access discovery
	// import request|apply`, `access discovery dismiss` and `access accounts`.
	// A261 adds `access checkouts request|reveal|checkin|list|get`.
	// A267 adds `access discovery hosts list|save|scan|run`, then
	// `access discovery rotation preview|queue|get|steps`. A269 adds
	// `access sessions recording-index`. A272 adds `access emergency checkout`.
	// A274 adds `access signins list`. A275 adds `access recordings search`.
	// A276 adds `access account-flags list|scan|propose|apply` and `access
	// reviews result`. A278 adds `access gateway-pools list|save|delete`.
	// A162-L5 adds `revocation relay-waits`. Q1-L2 adds `access reviews
	// retry-revocation`. N5-L3 adds `workloads jwt-keys list|rotate`.
	// A171-L1 adds `discovery findings unblock-oauth-app`. A235-L3 adds
	// `secrets projects rename` and `secrets projects environments rename`.
	// A237-L3 adds `secrets scoped-syncs replace`. A238-L7 adds `secrets
	// sessions end`. A239-L5 adds `secrets leases totp-seed`. A246-L1 adds
	// `platform upgrade-preflight`. A259-L4 adds `access sessions pods`.
	// AUD-O1 adds `discovery weak-key-audit run`. N1-L1 adds `external-cas
	// held-issues` and `external-cas held-issues resume`. N1-L2 adds
	// `external-cas adcs-requests`. N9-L2 adds `mdm check-in-wave ask`, `mdm
	// check-in-wave run` and `mdm check-in-waves`. P3-L1 adds `migrations
	// plan-cohorts`. P9-L1 adds `code-signing keys attach-certificate`.
	// P9-L2 adds code-signing rekor-bundle (888). Q6-O1 adds `secrets
	// honeytokens files list` and `secrets honeytokens files retire` (890).
	// Q6-O2 adds `secrets honeytokens kubernetes register`, `list`, `retire`
	// and `report-audit-events` (894). OD-8 adds `ca authorities
	// standing-approvals list`, `grant` and `revoke` (897). OD-9 adds
	// `access bundles standing-approvals list`, `grant` and `revoke` (900).
	// A236-L4 adds `secrets deleted list`, `restore` and `purge` (903).
	// M3-L4 adds `discovery findings replace-cloud-key` (904). M4-L3 adds
	// `workloads tokens introspect` (905). Three missing read paths for the
	// application view and project member access brought the set to 908;
	// CR-332 adds offline PCAS approval prepare/assemble (910).
	// CR-126 publishes the AGID revocation evidence pin (911).
	// N0025 adds `spiffe upstream-jwt-keys revoke` (912).
	// C0471 adds `integrations slack links` and `unlink` (914).
	// C0104 adds `transit keys trim` and `transit keys delete` (916).
	// M0084 adds `acme caa-policy show` and `set` (918).
	// C0463 adds `ssh krl adoptions`, `adoption` and `reset` (921).
	// `certificates new-request` creates a composite ML-DSA key and request locally (922).
	// C0374 adds `code-signing keys detach-certificate` (923).
	// `discovery sources update` changes a saved source (924).
	// C0385 adds the three `attestation-challenge` commands (926).
	// The tenant single-operator setting adds `tenant single-operator get` and `set` (928).
	// Tenant-held provider permissions add `tenant provider-permissions get` and `set` (930).
	// The governed release of uncertain deliveries adds `uncertain-deliveries list` and `release` (932).
	// First-run administration adds five tenant and checklist commands.
	// The tenant local sign-in policy adds one authenticated read command.
	// The exact certificate fingerprint lookup is the 940th CLI command.
	// Selected certificate export adds a read-only switching command.
	// Application backend review records the expected destinations for a rollout.
	if !out["identities application backends"] {
		t.Fatal("missing command for reviewing application backends")
	}
	if !out["identities application recheck"] {
		t.Fatal("missing command for requesting fresh observations of reviewed backends")
	}
	if !out["identities application cbom"] {
		t.Fatal("missing command for exporting a signed application CBOM")
	}
	if !out["cbom compare-application"] {
		t.Fatal("missing command for comparing signed exports with an application catalog")
	}
	if !out["cbom application"] || !out["cbom compare-live"] {
		t.Fatal("missing application inventory or live comparison")
	}
	if !out["cbom review-catalog"] {
		t.Fatal("missing command for saving a reviewed application catalog")
	}
	if !out["cbom export-application"] || !out["cbom verify-application"] {
		t.Fatal("missing signed application export or offline verifier")
	}
	if !out["cbom trace-application"] {
		t.Fatal("missing offline source and runtime evidence command")
	}
	if !out["cbom inspect-import"] {
		t.Fatal("missing offline CBOM import preview")
	}
	if !out["cbom sync-ticket"] || !out["cbom ticket-sync"] {
		t.Fatal("missing ticket synchronization or receipt command")
	}
	for _, command := range []string{"notifications accept", "notifications handoff", "notifications resolve", "connectors deliveries retry"} {
		if !out[command] {
			t.Fatalf("missing operator response command %q", command)
		}
	}
	for _, command := range []string{"owners expiry-coverage show", "owners expiry-coverage set"} {
		if !out[command] {
			t.Fatalf("missing expiry coverage command %q", command)
		}
	}
	for _, command := range []string{"connector target installation-preview", "connector target installation-check", "connector target installation-status"} {
		if !out[command] {
			t.Fatalf("missing installed-certificate handoff command %q", command)
		}
	}
	// The offline `compliance evidence-pack verify` raised it to 965, and
	// `compliance report-schedules run` to 968, on the compliance reporting row. The
	// person's own access requests, their withdrawal and their own profile make 971; listing the people who signed in through a provider and ending their sessions make 973.
	// The restore notice's two commands and `revocation compare` make 976, and the
	// code-signing key list, disable and enable make 979, withdrawing an approval request 980, and getting a key's certificate from a CA 981. The CA behind SCEP and the certificates without a revocation address make 983, the list of open terminals 984. The host agents that serve SPIFFE workloads make 985, ending an agent's job 986, closing sites and the auditor's list 988, the list of declared discovery segments 989, and cancelling an upgrade campaign 990, and ending a halted migration run 991. The people an owner record names are asked and answer with four more, which make 995, and listing what a CA signed for keys held outside trstctl makes 996. Changing the profile of an identity makes 997.
	// Reading what Home names first makes 998, previewing the bindings of many sites and closing a ticket 1000, changing a discovery source 1001, changing a privileged target 1002, and moving everything one CA issued 1009.
	// Listing the ServiceNow and Jira tickets and closing one make 1011, trying a rotation's retirement again 1012, and checking an external CA 1013.
	// Listing, registering, releasing and withdrawing agents, with the withdrawal
	// preview, make 1018, and testing a trust source 1019. The provider's overview of every
	// customer and an erasure receipt make 1021. The four Workload API identity commands and
	// the delegation build command make 1026. Handing sites over and listing the handed-over
	// ones make 1028. Opening and ending a provider's work session, the directory check and the
	// leaver make 1032. Taking certificates back, revoking a serial of a private CA and
	// refusing a proposed rule make 1035. Taking a handed-over site back makes 1036. A person's
	// own access keys and the rule for them make 1041. Taking services of a compromise run
	// back, revoking what it replaced and removing the anchors of that CA make 1044. Reading
	// every change of a provider's work session makes 1045. Asking a CA for a renewal window
	// now makes 1046. Listing, putting back and handing over changed host files make 1049.
	// Making and exchanging a code-signing key make 1051. Trying a rule on past requests,
	// reading how the installation is governed and verifying a saved review result make 1054.
	// Deleting a discovery source, and listing and removing what was written into accounts,
	// make 1058. Listing, opening, showing and closing an incident of compromise make 1062,
	// listing the reconciled offline emergency certificates 1063 and publishing the last
	// revocation list of a CA 1064. The DNS names of a provider's customer make 1069.
	// The estate commands make 1088.
	// The fetch list, confirmation and card preview make 1091. Taking on a customer (its
	// sign-in, proof, first administrator and staff) makes 1108. Asking for the revocation of
	// an emergency certificate makes 1109. The ServiceNow sync makes 1121,
	// the cases for privileged access, with the offline check of an export, 1139,
	// listing and revoking what is left of a move to another CA 1141, the recurring access
	// reviews 1158, central policy for several installations 1188, the migration
	// across forests, with the offline check of its evidence, 1209, reading one rule
	// version 1210, ordered rollouts 1225, checking a delegated call (offline and
	// online) and waiting for an issuance 1228, the offline checks of a recording and
	// of a feed's copy 1230, the three sign-in check commands 1233, and
	// allowing and withdrawing a software key 1235.
	// Keys in an appliance's HSM: listing, the support table and marking one removed 1238.
	// Explicit collection schedules for an installation and a forest make 1240.
	if len(out) != 1240 {
		t.Fatalf("CLI commands = %d, want 1240", len(out))
	}
	return out
}
