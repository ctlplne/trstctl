// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// replayFromStart names every function that may read the history from its
// beginning, with the reason. Anything a person, a certificate, an agent job or
// a schedule waits on must ask an index or start at a remembered position
// instead: a read of the whole history costs more every day.
var replayFromStart = func() map[string]string {
	named := map[string]string{}
	for reason, functions := range map[string]string{
		"Runs at a start, a rebuild, a backup, a restore or a history rewrite.": `
			internal/backup/backup.go:VerifyLogMatchesWithKey
			internal/eventprivacy/erasure_plan.go:WithPlan
			ee/provider/eventsource_bootstrap.go:captureLegacyAuthority
			ee/provider/projection_receipts.go:recoverHistory
			internal/orchestrator/orchestrator.go:rewriteLifecycleOutboxFromCanonicalHistory
			internal/projections/certificate_issuance_receipt.go:backfillCertificateIssuanceReceipts
			internal/projections/full_restore_partial.go:RebuildFullRestorePartial
			internal/projections/lifecycle_classification_quarantine.go:classifyRetainedTenantLifecycle
			internal/projections/extension_fold.go:replaceExtensionViews
			internal/projections/projections.go:rebuildFromPlannedHistory
			internal/projections/rewrap_recovery_history.go:StageTenantKeyRecoveryArtifactHistory
			internal/projections/rewrap_recovery_history.go:stageTenantKeyRecoveryHistoryThrough
			internal/projections/rewrap_recovery_pairs.go:preverifyRewrappedSourcePairs
			internal/projections/rewrap_recovery_pairs.go:preverifyRewrappedSyncOutbox
			internal/projections/rewrap_recovery_pairs.go:sourceCopyFromHistory
			internal/projections/tenant_quarantine_resolution.go:loadResolutions
			internal/server/backup.go:runRebuildAdmitted
			internal/server/breakglass_rotation.go:replayRotations
			internal/server/event_protection_startup.go:pendingDestruction
			internal/server/pkisecret_inventory_recovery.go:recoverLegacyPKISecretInventory
			internal/server/protocol_eval.go:newEvalProtocolProfileControl
			internal/server/restore_artifact_preflight.go:validateVerifiedRawHistory`,
		"Reads only rare event types, which do not grow with certificates.": `
			internal/auditarchive/reader.go:each
			internal/eventprivacy/source.go:replayLifetimeCut
			ee/provider/activity.go:ProviderActivity
			ee/provider/erasure_receipt.go:readErasureReceipt
			internal/agentid/revoke/interval.go:exceedanceRecorded
			internal/agentid/revoke/terminal.go:loadTerminalArtifactFromLog
			internal/api/provider_host_actions.go:recentProviderActions
			internal/eventprivacy/current_custody.go:VerifyCurrentCustody
			internal/events/replay_lookup.go:ReplayThroughAndLookup
			internal/orchestrator/certificate_recording.go:certificateRecordingLifetimeFloor
			internal/orchestrator/tenant_registration.go:recoverErasedTenantOffboard
			internal/orchestrator/tenant_registration.go:requireInitialTenantHistory
			internal/projections/snapshot_protection.go:snapshotProtection
			internal/server/ca_signed_intermediates.go:signedBeforeCertificatesWereKept`,
		"Reads only this tenant's indexed Provider permission changes to check the grant at queue time and every later refusal.": `
			ee/providerservices/delivery.go:customerAllows`,
		"Reads one tenant's whole history of its own, which its answer is made of.": `
			internal/api/privacy_person.go:personRecords
			internal/api/compliance_scheduled.go:replayScheduledAuditSummary
			internal/decommission/retirement/coordinator.go:snapshot
			internal/decommission/retirement/outbox.go:replayEvidence
			internal/decommission/retirement/outbox.go:replayTenantFrame`,
		"Search and export of the change history itself.": `
			internal/api/evidence_reports.go:buildEvidenceReport
			internal/audit/retention_checkpoint.go:VerifyCheckpointSourceRetained
			internal/query/readers.go:readLog`,
		"The fallback while receipts are unfilled or cannot name a record written before them.": `
			internal/server/certificate_evidence.go:replayTenantTypes
			internal/server/managed_ca_leaf_recovery.go:managedCAMintForSerial
			internal/server/pkisecret_inventory_recovery.go:pkiSecretMintForSerial`,
		"Once for each tenant.": `
			internal/server/control_plane_keygen_upgrade.go:controlPlaneKeygenDeprecationEvents`,
		"Not indexed yet: grows with one tenant's records of these types.": `
			internal/agentid/revoke/cascade.go:tenantPrefix
			internal/pqcmigration/cutover.go:tenantAcks
			internal/projections/dynamic_secret_lifecycle.go:FindLegacyDynamicSecretIssuedSource
			internal/projections/dynamic_secret_lifecycle.go:ValidateRetainedDynamicSecretRevocationSource`,
		"A measuring tool, not a part of the product.": `
			internal/perf/live.go:latestEvent`,
	} {
		for _, function := range strings.Fields(functions) {
			named[function] = reason
		}
	}
	return named
}()

// The position of the "from" argument of each replay function.
var replayFromArgument = map[string]int{
	"Replay": 1, "ReplayThrough": 1, "ReplayTypesThrough": 1,
	"ReplayTenantThrough": 2, "ReplayTenantTypesThrough": 2,
	"ReplayTenantIndexedTypesThrough": 2, "ReplayTenantMetadataTypesThrough": 2, "ReplayTenantTailThrough": 2,
	"replayProjectionThrough": 2,
}

// The rule sees a start written as 0 or 1. A start held in a variable is for
// review to judge.
func TestNoNewReplayFromTheStartOfHistory(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]bool{}
	for _, dir := range repotree.Trees(t, "internal", "ee", "cmd") {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(function, func(node ast.Node) bool {
					if replaysFromStart(node) {
						found[filepath.ToSlash(relative)+":"+function.Name.Name] = true
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var added, gone []string
	for name := range found {
		if replayFromStart[name] == "" {
			added = append(added, name)
		}
	}
	for name := range repotree.DropPaid(t, maps.Clone(replayFromStart)) {
		if !found[name] {
			gone = append(gone, name)
		}
	}
	sort.Strings(added)
	sort.Strings(gone)
	if len(added) > 0 {
		t.Errorf("new reads of the history from its beginning; use an index or a remembered position, or name the function and why in replayFromStart:\n%s", strings.Join(added, "\n"))
	}
	if len(gone) > 0 {
		t.Errorf("listed in replayFromStart but no longer reading from the beginning:\n%s", strings.Join(gone, "\n"))
	}
}

func replaysFromStart(node ast.Node) bool {
	call, ok := node.(*ast.CallExpr)
	if !ok {
		return false
	}
	var name string
	switch function := call.Fun.(type) {
	case *ast.SelectorExpr:
		name = function.Sel.Name
	case *ast.Ident:
		name = function.Name
	}
	at, ok := replayFromArgument[name]
	if !ok || len(call.Args) <= at {
		return false
	}
	literal, ok := call.Args[at].(*ast.BasicLit)
	return ok && (literal.Value == "0" || literal.Value == "1")
}
