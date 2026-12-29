// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

// TestFullBackupRestoreIncludesPostgresState is the RESIL-001 drill: a full DR
// backup must restore BOTH sides of state, not only the event-sourced read model.
// It seeds one row in every table classified as RecoveredFromPostgresBackup,
// exports that independent state, restores a fresh event log, rebuilds projections
// from the log, imports the PostgreSQL artifact, and verifies each independent
// table is present again.
func TestFullBackupRestoreIncludesPostgresState(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL + NATS")
	}
	ctx := context.Background()
	src := newStore(t)
	srcLog := openLog(t)
	resetFullDRState(t, src)
	registration, err := srcLog.Append(ctx, events.Event{
		ID: events.NewID(), Type: projections.EventTenantRegistered,
		TenantID: tenantA, Data: tenantRegistered("full-dr-tenant"),
	})
	if err != nil {
		t.Fatalf("append full-DR tenant registration: %v", err)
	}
	if err := projections.New(src).Apply(ctx, registration); err != nil {
		t.Fatalf("project full-DR tenant registration: %v", err)
	}

	orch := orchestrator.NewOrchestrator(srcLog, src, orchestrator.NewOutbox(src))
	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "payments", "")
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	expires := time.Now().UTC().Add(24 * time.Hour)
	if _, err := orch.RecordCertificate(ctx, tenantA, store.Certificate{
		OwnerID: &owner.ID, Subject: "CN=payments.svc", Serial: "01", Fingerprint: "dr-full-fp",
		KeyAlgorithm: "ECDSA-P256", NotAfter: &expires, Source: "issued",
	}); err != nil {
		t.Fatalf("RecordCertificate: %v", err)
	}
	if err := src.RequireLiveTenantService(ctx, tenantA); err != nil {
		t.Fatalf("active source tenant refused: %v", err)
	}
	if _, err := orch.UpsertTenantMember(ctx, tenantA, store.TenantMember{
		Subject: "full-dr-pending-offboard", Roles: []string{"viewer"}, Source: "manual",
	}); err != nil {
		t.Fatalf("seed projected member for pending offboard: %v", err)
	}
	// A key-claim reservation can be backed up between the first durable
	// PostgreSQL write and the event append. Its public CSR and exact pending
	// event must survive full DR so a retry cannot generate a second signer key.
	const claimCeremony = "00000000-0000-4000-8000-00000000ca02"
	const claimHandle = "full-dr-pending-ca-signer-handle"
	if err := src.ClaimCASignerHandle(ctx, tenantA, claimCeremony, claimHandle); err != nil {
		t.Fatalf("seed global CA signer claim: %v", err)
	}
	srcClaim, err := src.ReserveCASignerPreparation(ctx, store.CASignerPreparation{
		TenantID: tenantA, CeremonyID: claimCeremony, Handle: claimHandle,
		IssuerSHA256: strings.Repeat("c", 64), Purpose: "prepare-existing-ca:full-dr",
		CSRPEM:       "-----BEGIN CERTIFICATE REQUEST-----\nFULLDRPUBLICCSR\n-----END CERTIFICATE REQUEST-----",
		EventID:      "full-dr-pending-ca-csr-event",
		EventTime:    time.Now().UTC().Truncate(time.Microsecond),
		EventActor:   []byte(`{"subject":"full-dr-ca-operator","roles":["admin"]}`),
		EventPayload: []byte(`{"ceremony_id":"00000000-0000-4000-8000-00000000ca02","csr_sha256":"full-dr-public-csr"}`),
	})
	if err != nil || srcClaim.Status != "pending" {
		t.Fatalf("seed pending CA signer preparation: status=%q err=%v", srcClaim.Status, err)
	}
	const pamSessionID = "00000000-0000-4000-8000-00000000a535"
	pamStart, err := json.Marshal(projections.PAMSessionStarted{
		ID: pamSessionID, TargetType: "postgres", TargetID: "full-dr-db",
		Role: "read", Status: "active", Subject: "full-dr-operator",
		RequestedBy: "full-dr-operator", StartedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("marshal full-DR PAM session: %v", err)
	}
	pamEvent, err := srcLog.Append(ctx, events.Event{
		ID: events.NewID(), Type: projections.EventPAMSessionStarted,
		TenantID: tenantA, Data: pamStart,
	})
	if err != nil {
		t.Fatalf("append full-DR PAM session: %v", err)
	}
	if err := projections.New(src).Apply(ctx, pamEvent); err != nil {
		t.Fatalf("project full-DR PAM session: %v", err)
	}
	seedRecoveredFromPostgresTables(t, src, registration.ID, registration.Sequence)
	// This command is deliberately pending before its event append. Its token
	// row is still active, so only the independent PostgreSQL fence can deny
	// the bearer across a full backup/restore cut.
	srcPending, err := src.ListPendingAPITokenRevocations(ctx, tenantA, 10)
	if err != nil || len(srcPending) != 1 {
		t.Fatalf("source pending API-token revocation fence: rows=%d err=%v", len(srcPending), err)
	}
	if _, err := src.LookupAPITokenByHash(ctx, "full-dr-api-token-hash"); !store.IsNotFound(err) {
		t.Fatalf("source pending API-token revocation admitted bearer: %v", err)
	}
	srcMethodPending, err := src.ListPendingMachineAuthMethodCommands(ctx, tenantA, 10)
	if err != nil || len(srcMethodPending) != 1 || !srcMethodPending[0].TargetDisabled {
		t.Fatalf("source pending machine-auth disable fence: rows=%+v err=%v", srcMethodPending, err)
	}
	if disabled, err := src.DisabledMachineAuthMethods(ctx, tenantA); err != nil || !disabled["full-dr-token"] {
		t.Fatalf("source pending machine-auth method admitted login: disabled=%v err=%v", disabled, err)
	}
	srcOffboardPending, err := src.ListPendingTenantMemberOffboardCommands(ctx, tenantA, 10)
	if err != nil || len(srcOffboardPending) != 1 ||
		srcOffboardPending[0].Event.ID != "00000000-0000-0000-0000-00000000a022" {
		t.Fatalf("source pending member offboard fence: rows=%+v err=%v", srcOffboardPending, err)
	}
	if _, err := src.LookupAPITokenByHash(ctx, "full-dr-offboard-api-token-hash"); !store.IsNotFound(err) {
		t.Fatalf("source pending member offboard admitted bearer: %v", err)
	}
	srcRolePending, err := src.ListPendingTenantMemberUpsertCommands(ctx, tenantA, 10)
	if err != nil || len(srcRolePending) != 1 ||
		srcRolePending[0].Event.ID != "00000000-0000-0000-0000-00000000a028" ||
		srcRolePending[0].PrivacyEventID == nil ||
		*srcRolePending[0].PrivacyEventID != "full-dr-privacy-role-event" {
		t.Fatalf("source pending member role fence: rows=%+v err=%v", srcRolePending, err)
	}
	if _, _, _, pending, err := src.MemberSessionAuthority(ctx, tenantA, "full-dr-pending-role"); err != nil || !pending {
		t.Fatalf("source pending member role admitted cookie: pending=%t err=%v", pending, err)
	}
	srcAgentPending, err := src.ListPendingAgentRemovals(ctx, tenantA, 10)
	if err != nil || len(srcAgentPending) != 2 {
		t.Fatalf("source pending agent removal fences: rows=%+v err=%v", srcAgentPending, err)
	}
	if denied, err := src.AgentOffboarded(ctx, tenantA, "00000000-0000-0000-0000-00000000a024"); err != nil || !denied {
		t.Fatalf("source pending agent offboard admitted work: denied=%t err=%v", denied, err)
	}
	if denied, err := src.AgentCertRevoked(ctx, tenantA, "00000000-0000-0000-0000-00000000a026", "full-dr-agent-serial", ""); err != nil || !denied {
		t.Fatalf("source pending agent certificate revoke admitted work: denied=%t err=%v", denied, err)
	}
	assertFullDRRemoteDeliveryRetained(t, src)
	if err := src.RequireLiveTenantService(ctx, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("suspended source tenant admitted: %v", err)
	}
	srcTick, err := src.GetSecretRotationScheduleTick(ctx, tenantA, "full-dr-idempotency")
	if err != nil {
		t.Fatalf("load source scheduled-rotation tick: %v", err)
	}

	// The tenant's erasure-reference key exists only in PostgreSQL (N0220): a
	// restore that lost it would re-key the tenant and orphan every reference.
	srcRefKey, err := src.EnsureTenantPrivacyRefKey(ctx, tenantA, bytes.Repeat([]byte{0x22}, store.PrivacyRefSaltSize))
	if err != nil || srcRefKey.Scheme != store.PrivacyRefSchemeKeyed {
		t.Fatalf("seed tenant erasure-reference key: %+v, %v", srcRefKey, err)
	}

	srcCounts := recoveredTableCounts(t, src)
	var unseeded []string
	for _, table := range backup.RecoveredFromPostgresBackup {
		if table == "privacy_subject_erasure_preparations" {
			if srcCounts[table] != 0 {
				t.Fatalf("healthy full DR fixture has %d active privacy preparation(s), want zero", srcCounts[table])
			}
			continue
		}
		if srcCounts[table] == 0 {
			unseeded = append(unseeded, table)
		}
	}
	if len(unseeded) != 0 {
		t.Fatalf("full DR fixture did not seed %v", unseeded)
	}
	srcProviderState := providerRecoveryState(t, src)
	srcOwners := ownerNames(t, src, tenantA)
	srcCerts := certFingerprints(t, src, tenantA)

	var eventsBuf bytes.Buffer
	if _, err := backup.WriteLog(ctx, srcLog, &eventsBuf); err != nil {
		t.Fatalf("WriteLog: %v", err)
	}
	var pgBuf bytes.Buffer
	exportSummary, err := backup.WritePostgresState(ctx, src, &pgBuf)
	if err != nil {
		t.Fatalf("WritePostgresState: %v", err)
	}
	wantExportRecords := 0
	for _, count := range srcCounts {
		wantExportRecords += count
	}
	if exportSummary.Records != wantExportRecords {
		t.Fatalf("postgres-state export rows = %d, want exact pinned source row count %d", exportSummary.Records, wantExportRecords)
	}

	dst := newStore(t)
	resetFullDRState(t, dst)
	restoredLog := openLog(t)
	if _, err := backup.RestoreLog(ctx, restoredLog, bytes.NewReader(eventsBuf.Bytes())); err != nil {
		t.Fatalf("RestoreLog: %v", err)
	}
	if err := projections.New(dst).Rebuild(ctx, restoredLog); err != nil {
		t.Fatalf("Rebuild from restored log: %v", err)
	}
	restoreSummary, err := backup.RestorePostgresState(ctx, dst, bytes.NewReader(pgBuf.Bytes()))
	if err != nil {
		t.Fatalf("RestorePostgresState: %v", err)
	}
	if restoreSummary.Records != exportSummary.Records {
		t.Fatalf("restored PostgreSQL rows = %d, want %d", restoreSummary.Records, exportSummary.Records)
	}

	if got := ownerNames(t, dst, tenantA); !sameStrings(got, srcOwners) {
		t.Errorf("owners after full restore = %v, want %v", got, srcOwners)
	}
	if got := certFingerprints(t, dst, tenantA); !sameStrings(got, srcCerts) {
		t.Errorf("certificates after full restore = %v, want %v", got, srcCerts)
	}
	dstCounts := recoveredTableCounts(t, dst)
	dstClaim, err := dst.GetCASignerPreparation(ctx, tenantA, claimCeremony, claimHandle)
	if err != nil || dstClaim.Status != "pending" ||
		dstClaim.TenantID != srcClaim.TenantID || dstClaim.CeremonyID != srcClaim.CeremonyID ||
		dstClaim.Handle != srcClaim.Handle || dstClaim.IssuerSHA256 != srcClaim.IssuerSHA256 ||
		dstClaim.Purpose != srcClaim.Purpose || dstClaim.CSRPEM != srcClaim.CSRPEM ||
		dstClaim.EventID != srcClaim.EventID || !dstClaim.EventTime.Equal(srcClaim.EventTime) ||
		!bytes.Equal(dstClaim.EventActor, srcClaim.EventActor) ||
		!bytes.Equal(dstClaim.EventPayload, srcClaim.EventPayload) {
		t.Fatalf("restored pending CA signer claim changed: status=%q err=%v", dstClaim.Status, err)
	}
	dstPending, err := dst.ListPendingAPITokenRevocations(ctx, tenantA, 10)
	if err != nil || len(dstPending) != 1 ||
		dstPending[0].TokenID != srcPending[0].TokenID ||
		dstPending[0].Event.ID != srcPending[0].Event.ID ||
		!bytes.Equal(dstPending[0].Event.Data, srcPending[0].Event.Data) {
		t.Fatalf("restored pending API-token revocation fence: source=%+v destination=%+v err=%v", srcPending, dstPending, err)
	}
	if token, err := dst.GetAPIToken(ctx, tenantA, srcPending[0].TokenID); err != nil || token.RevokedAt != nil {
		t.Fatalf("restored token read model should remain active while command is pending: row=%+v err=%v", token, err)
	}
	if _, err := dst.LookupAPITokenByHash(ctx, "full-dr-api-token-hash"); !store.IsNotFound(err) {
		t.Fatalf("restored pending API-token revocation admitted bearer: %v", err)
	}
	dstMethodPending, err := dst.ListPendingMachineAuthMethodCommands(ctx, tenantA, 10)
	if err != nil || len(dstMethodPending) != 1 ||
		dstMethodPending[0].Event.ID != srcMethodPending[0].Event.ID ||
		!bytes.Equal(dstMethodPending[0].Event.Data, srcMethodPending[0].Event.Data) {
		t.Fatalf("restored pending machine-auth disable fence: source=%+v destination=%+v err=%v",
			srcMethodPending, dstMethodPending, err)
	}
	if disabled, err := dst.DisabledMachineAuthMethods(ctx, tenantA); err != nil || !disabled["full-dr-token"] {
		t.Fatalf("restored pending machine-auth method admitted login: disabled=%v err=%v", disabled, err)
	}
	dstOffboardPending, err := dst.ListPendingTenantMemberOffboardCommands(ctx, tenantA, 10)
	if err != nil || len(dstOffboardPending) != 1 ||
		dstOffboardPending[0].Event.ID != srcOffboardPending[0].Event.ID ||
		!bytes.Equal(dstOffboardPending[0].Event.Data, srcOffboardPending[0].Event.Data) {
		t.Fatalf("restored pending member offboard fence: source=%+v destination=%+v err=%v",
			srcOffboardPending, dstOffboardPending, err)
	}
	if _, err := dst.LookupAPITokenByHash(ctx, "full-dr-offboard-api-token-hash"); !store.IsNotFound(err) {
		t.Fatalf("restored pending member offboard admitted bearer: %v", err)
	}
	dstRolePending, err := dst.ListPendingTenantMemberUpsertCommands(ctx, tenantA, 10)
	if err != nil || len(dstRolePending) != 1 ||
		dstRolePending[0].Event.ID != srcRolePending[0].Event.ID ||
		dstRolePending[0].PrivacyEventID == nil ||
		*dstRolePending[0].PrivacyEventID != *srcRolePending[0].PrivacyEventID ||
		!bytes.Equal(dstRolePending[0].Event.Data, srcRolePending[0].Event.Data) {
		t.Fatalf("restored pending member role fence: source=%+v destination=%+v err=%v",
			srcRolePending, dstRolePending, err)
	}
	if _, _, _, pending, err := dst.MemberSessionAuthority(ctx, tenantA, "full-dr-pending-role"); err != nil || !pending {
		t.Fatalf("restored pending member role admitted cookie: pending=%t err=%v", pending, err)
	}
	dstAgentPending, err := dst.ListPendingAgentRemovals(ctx, tenantA, 10)
	if err != nil || len(dstAgentPending) != len(srcAgentPending) {
		t.Fatalf("restored pending agent removal fences: source=%+v destination=%+v err=%v",
			srcAgentPending, dstAgentPending, err)
	}
	for i := range srcAgentPending {
		if dstAgentPending[i].AgentID != srcAgentPending[i].AgentID ||
			dstAgentPending[i].Kind != srcAgentPending[i].Kind ||
			dstAgentPending[i].Serial != srcAgentPending[i].Serial ||
			dstAgentPending[i].Event.ID != srcAgentPending[i].Event.ID ||
			!bytes.Equal(dstAgentPending[i].Event.Data, srcAgentPending[i].Event.Data) {
			t.Fatalf("restored agent removal command %d changed: source=%+v destination=%+v", i,
				srcAgentPending[i], dstAgentPending[i])
		}
	}
	if denied, err := dst.AgentOffboarded(ctx, tenantA, "00000000-0000-0000-0000-00000000a024"); err != nil || !denied {
		t.Fatalf("restored pending agent offboard admitted work: denied=%t err=%v", denied, err)
	}
	if denied, err := dst.AgentCertRevoked(ctx, tenantA, "00000000-0000-0000-0000-00000000a026", "full-dr-agent-serial", ""); err != nil || !denied {
		t.Fatalf("restored pending agent certificate revoke admitted work: denied=%t err=%v", denied, err)
	}
	if destination, found, err := dst.AgentJobAttemptBinding(ctx, tenantA, "b9445160-dbc6-48fa-9c13-f078943486a9", 4242, 1); err != nil || !found || destination != "connector.deploy" {
		t.Fatalf("restored original agent recipient cannot authorize its exact completion: destination=%q found=%v err=%v", destination, found, err)
	}
	for _, table := range backup.RecoveredFromPostgresBackup {
		if dstCounts[table] != srcCounts[table] {
			t.Errorf("%s restored rows = %d, want %d", table, dstCounts[table], srcCounts[table])
		}
	}
	if quarantined, err := dst.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("restored quarantine admission marker missing: quarantined=%v err=%v", quarantined, err)
	}
	// A restored row must still enforce one-use enrollment. Equal row counts
	// alone would miss a bad hash, wrong tenant, or lost uniqueness authority.
	if claimed, err := dst.ConsumeMDMSCEPNonce(ctx, tenantA, "full-dr-spent-mdm-scep-nonce", time.Now().UTC().Add(time.Hour)); err != nil || claimed {
		t.Fatalf("restored spent MDM SCEP nonce was reusable: claimed=%t err=%v", claimed, err)
	}
	if claimed, err := dst.ConsumeMDMSCEPNonce(ctx, tenantB, "full-dr-spent-mdm-scep-nonce", time.Now().UTC().Add(time.Hour)); err != nil || !claimed {
		t.Fatalf("other tenant could not independently claim MDM SCEP nonce: claimed=%t err=%v", claimed, err)
	}
	restoredCursor, err := dst.GetSecretRotationScheduleScanCursor(ctx, tenantA)
	if err != nil || restoredCursor.AfterScheduleID != "00000000-0000-4000-8000-00000000a106" ||
		restoredCursor.Generation != 500 || restoredCursor.LeaseToken != "" {
		t.Fatalf("rotation scan cursor changed across full DR: %+v err=%v", restoredCursor, err)
	}
	restoredRefKey, err := dst.EnsureTenantPrivacyRefKey(ctx, tenantA, bytes.Repeat([]byte{0x33}, store.PrivacyRefSaltSize))
	if err != nil || restoredRefKey.Scheme != srcRefKey.Scheme || !bytes.Equal(restoredRefKey.Salt, srcRefKey.Salt) {
		t.Fatalf("tenant erasure-reference key changed across full DR: source=%+v restored=%+v err=%v", srcRefKey, restoredRefKey, err)
	}
	restoredTick, err := dst.GetSecretRotationScheduleTick(ctx, tenantA, "full-dr-idempotency")
	if err != nil || restoredTick.IdempotencyKey != srcTick.IdempotencyKey ||
		restoredTick.RequestBinding != srcTick.RequestBinding ||
		!restoredTick.DueThrough.Equal(srcTick.DueThrough) || restoredTick.Phase != "terminal" ||
		restoredTick.StartScheduleID != srcTick.StartScheduleID ||
		restoredTick.AfterScheduleID != srcTick.AfterScheduleID ||
		restoredTick.TerminalHTTPStatus == nil || srcTick.TerminalHTTPStatus == nil ||
		*restoredTick.TerminalHTTPStatus != *srcTick.TerminalHTTPStatus ||
		!bytes.Equal(restoredTick.TerminalBody, srcTick.TerminalBody) {
		t.Fatalf("rotation tick authority changed across full DR: source=%+v restored=%+v err=%v", srcTick, restoredTick, err)
	}
	if got := providerRecoveryState(t, dst); got != srcProviderState {
		t.Errorf("provider registry and break-glass state after restore = %+v, want %+v", got, srcProviderState)
	}
	// Core recovery has no licensed Provider attachment. Preserve the security
	// consequence of the recovered restriction, not just the registry's bytes.
	if _, err := dst.GetTenant(ctx, tenantA); err != nil {
		t.Fatalf("restored core tenant missing: %v", err)
	}
	if err := dst.RequireLiveTenantService(ctx, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("restored suspended tenant admitted without Provider attachment: %v", err)
	}
	assertFullDRRemoteDeliveryRetained(t, dst)
	restoredFence, err := dst.GetApplicationSecretMutationFence(ctx, tenantA, "app/pending")
	if err != nil {
		t.Fatalf("load restored application-secret fence actor: %v", err)
	}
	wantFenceActor := &events.Actor{Subject: "full-dr-secret-actor", Roles: []string{"auditor", "operator"}}
	if !reflect.DeepEqual(restoredFence.Actor, wantFenceActor) ||
		restoredFence.ActorSubjectRef != privacy.SubjectRef(tenantA, wantFenceActor.Subject) {
		t.Fatalf("application-secret fence actor changed across full DR: %+v", restoredFence)
	}
	batch, err := dst.GetApplicationSecretImportBatch(ctx, tenantA, "00000000-0000-0000-0000-00000000a018")
	if err != nil || len(batch.Names) != 1 || batch.Names[0] != "app/pending-batch" ||
		batch.Actor == nil || batch.Actor.Subject != "full-dr-batch-actor" || len(batch.Payload) == 0 {
		t.Fatalf("application-secret batch command and name fence changed across full DR: %+v err=%v", batch, err)
	}
	batchReceipt, err := dst.GetApplicationSecretImportReceipt(ctx, tenantA, "00000000-0000-0000-0000-00000000a019")
	if err != nil || len(batchReceipt.Items) != 1 || batchReceipt.Items[0].Name != "app/db" ||
		batchReceipt.Items[0].Version != 1 {
		t.Fatalf("application-secret batch receipt changed across full DR: %+v err=%v", batchReceipt, err)
	}
	if _, err := dst.GetApplicationSecretImportBatch(ctx, tenantB, batch.EventID); !store.IsNotFound(err) {
		t.Fatalf("other tenant could read restored batch command: %v", err)
	}
	const restoredScheduleID = "00000000-0000-4000-8000-00000000a106"
	restoredCommand, err := dst.GetLatestSecretRotationScheduleCommand(ctx, tenantA, restoredScheduleID)
	if err != nil {
		t.Fatalf("load restored scheduled-rotation command: %v", err)
	}
	wantRotationRunID := orchestrator.SecretRotationScheduleRunID(
		tenantA, restoredCommand.TenantRegistrationEventSequence,
		restoredScheduleID, restoredCommand.DueAt)
	if restoredCommand.Status != "claimed" ||
		restoredCommand.RunID != wantRotationRunID ||
		restoredCommand.CommandKey != orchestrator.SecretRotationScheduleCommandKey(wantRotationRunID) ||
		restoredCommand.TerminalEventID != orchestrator.SecretRotationScheduleRunEventID(wantRotationRunID) ||
		restoredCommand.RequestBinding != strings.Repeat("6", 64) {
		t.Fatalf("scheduled-rotation command changed across full DR: %+v", restoredCommand)
	}
}

// TestFullRestoreFinalRebuildHealsPrivacyOperationMissingFromPostgresCut pins
// the append-ACK/projection-failure recovery boundary. The event log can contain
// the durable privacy receiver's source event while the paired PostgreSQL
// snapshot still has no receiver row. A preliminary rebuild heals that row, but
// restoring the older PostgreSQL artifact replaces it again. Full restore must
// therefore finish with another rebuild after the PostgreSQL import.
// A full restore puts the independent rows back while the read model holds only its tenants
// and their secret-sync commands (RebuildFullRestorePartial). A restored row that has to find
// its parent in any other table would refuse the whole backup as soon as somebody uses the
// column.
func TestRestoredRowsReferOnlyToWhatThePartialRebuildFills(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL")
	}
	// Nothing writes the identity of an attestation, so its reference is always empty.
	filled := []string{"tenants", "secret_sync_jobs", "identities"}
	rows, err := newStore(t).SystemPool().Query(t.Context(), `
		SELECT child.relname || ' -> ' || parent.relname || ' (' || r.conname || ')'
		  FROM pg_constraint r JOIN pg_class child ON child.oid = r.conrelid JOIN pg_class parent ON parent.oid = r.confrelid
		 WHERE r.contype = 'f' AND child.relnamespace = current_schema()::regnamespace AND child.relname = ANY($1)
		   AND NOT parent.relname = ANY($1) AND NOT parent.relname = ANY($2)
		 ORDER BY 1`, backup.RecoveredFromPostgresBackup, filled)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(refused) > 0 {
		t.Fatalf("a full restore refuses rows that use these references:\n%s", strings.Join(refused, "\n"))
	}
}

func TestFullRestoreFinalRebuildHealsPrivacyOperationMissingFromPostgresCut(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL + NATS")
	}
	ctx := context.Background()
	src := newStore(t)
	resetFullDRState(t, src)
	srcLog := openLog(t)

	const (
		eventID        = "full-dr-privacy-crash-event"
		operationID    = "full-dr-privacy-crash-operation"
		requestBinding = "sha256:full-dr-privacy-crash-command"
	)
	subjectRef := strings.Repeat("f", 64)
	payload, err := json.Marshal(projections.PrivacySubjectErased{
		OperationID:    operationID,
		RequestBinding: requestBinding,
		SubjectRef:     subjectRef,
		Reason:         "approved erasure",
		Counts: map[string]int{
			"owners": 1, "secret_rotation_schedule_ticks": 0,
			"secret_rotation_schedule_tick_rows":         0,
			"secret_rotation_schedule_commands":          0,
			"secret_rotation_schedule_outer_resolutions": 0,
		},
		RecoveryFences:        []store.PrivacyRecoveryFenceDisposition{},
		SchedulerDispositions: []store.SecretRotationSchedulePrivacyDisposition{},
	})
	if err != nil {
		t.Fatalf("marshal privacy erasure event: %v", err)
	}
	sourceEvent, err := srcLog.Append(ctx, events.Event{
		ID:            eventID,
		Type:          projections.EventPrivacySubjectErased,
		TenantID:      tenantA,
		SchemaVersion: projections.PrivacySubjectErasedEventSchemaVersion,
		Time:          time.Now().UTC(),
		Data:          payload,
	})
	if err != nil {
		t.Fatalf("append privacy erasure event: %v", err)
	}
	if _, err := src.GetPrivacySubjectErasureOperationByEventID(ctx, tenantA, eventID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("source receiver before projection error = %v, want pgx.ErrNoRows", err)
	}

	var eventsBuf bytes.Buffer
	if _, err := backup.WriteLog(ctx, srcLog, &eventsBuf); err != nil {
		t.Fatalf("WriteLog: %v", err)
	}
	var pgBuf bytes.Buffer
	pgSummary, err := backup.WritePostgresState(ctx, src, &pgBuf)
	if err != nil {
		t.Fatalf("WritePostgresState: %v", err)
	}
	if got := pgSummary.Tables["privacy_subject_erasure_operations"]; got != 0 {
		t.Fatalf("crash-shaped PostgreSQL cut has %d privacy receiver rows, want 0", got)
	}

	dst := newStore(t)
	resetFullDRState(t, dst)
	restoredLog := openLog(t)
	if _, err := backup.RestoreLog(ctx, restoredLog, bytes.NewReader(eventsBuf.Bytes())); err != nil {
		t.Fatalf("RestoreLog: %v", err)
	}
	if err := projections.New(dst).Rebuild(ctx, restoredLog); err != nil {
		t.Fatalf("preliminary Rebuild: %v", err)
	}
	if _, err := dst.GetPrivacySubjectErasureOperationByEventID(ctx, tenantA, eventID); err != nil {
		t.Fatalf("preliminary rebuild did not heal receiver: %v", err)
	}

	if _, err := backup.RestorePostgresState(ctx, dst, bytes.NewReader(pgBuf.Bytes())); err != nil {
		t.Fatalf("RestorePostgresState: %v", err)
	}
	if _, err := dst.GetPrivacySubjectErasureOperationByEventID(ctx, tenantA, eventID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("PostgreSQL import receiver error = %v, want pgx.ErrNoRows before final rebuild", err)
	}

	if err := projections.New(dst).Rebuild(ctx, restoredLog); err != nil {
		t.Fatalf("final Rebuild after PostgreSQL import: %v", err)
	}
	got, err := dst.GetPrivacySubjectErasureOperationByEventID(ctx, tenantA, eventID)
	if err != nil {
		t.Fatalf("final rebuild did not heal receiver: %v", err)
	}
	if got.OperationID != operationID || got.RequestBinding != requestBinding ||
		got.SubjectRef != subjectRef || got.EventSequence != sourceEvent.Sequence {
		t.Fatalf("healed receiver = %+v, want exact event-derived operation", got)
	}
}

func TestExactRestoreRebuildCheckpointCoversTrailingAndAllGapHistory(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL + NATS")
	}
	for _, tc := range []struct {
		name            string
		keepFirstTenant bool
		wantTenants     int
	}{
		{name: "trailing gap", keepFirstTenant: true, wantTenants: 2},
		{name: "all gap", wantTenants: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srcLog := openLog(t)
			if tc.keepFirstTenant {
				if _, err := srcLog.Append(ctx, events.Event{
					Type: projections.EventTenantRegistered, TenantID: tenantA,
					Data: tenantRegistered("kept-before-gap"),
				}); err != nil {
					t.Fatalf("append retained event: %v", err)
				}
			}
			pruned, err := srcLog.Append(ctx, events.Event{
				Type: projections.EventTenantRegistered, TenantID: tenantB,
				Data: tenantRegistered("deleted-into-gap"),
			})
			if err != nil {
				t.Fatalf("append event to prune: %v", err)
			}
			cut := pruned.Sequence
			//nolint:staticcheck // Exercise restore compatibility with pre-B-3375cb42 physical gaps.
			if err := srcLog.PruneTenantThroughCheckpoint(ctx, tenantB, cut, nil); err != nil {
				t.Fatalf("prune event into exact-history gap: %v", err)
			}

			var stream bytes.Buffer
			if _, err := backup.WriteLogThrough(ctx, srcLog, &stream, cut); err != nil {
				t.Fatalf("WriteLogThrough: %v", err)
			}
			restoredLog := openLog(t)
			if _, err := backup.RestoreLog(ctx, restoredLog, bytes.NewReader(stream.Bytes())); err != nil {
				t.Fatalf("RestoreLog: %v", err)
			}

			dst := newStore(t)
			p := projections.New(dst)
			if err := p.Rebuild(ctx, restoredLog); err != nil {
				t.Fatalf("Rebuild exact restored history: %v", err)
			}
			checkpoint, err := dst.ProjectionCheckpoint(ctx)
			if err != nil {
				t.Fatalf("ProjectionCheckpoint: %v", err)
			}
			if checkpoint != cut {
				t.Fatalf("checkpoint after rebuild = %d, want exact restored cut %d", checkpoint, cut)
			}

			next, err := restoredLog.Append(ctx, events.Event{
				Type: projections.EventTenantRegistered, TenantID: tenantB,
				Data: tenantRegistered("after-restored-gap"),
			})
			if err != nil {
				t.Fatalf("append after restored gap: %v", err)
			}
			if next.Sequence != cut+1 {
				t.Fatalf("next sequence = %d, want %d", next.Sequence, cut+1)
			}
			if err := p.ProjectCatchUp(ctx, restoredLog); err != nil {
				t.Fatalf("catch up event after restored gap: %v", err)
			}
			tenants, err := dst.ListTenants(ctx)
			if err != nil {
				t.Fatalf("ListTenants: %v", err)
			}
			if len(tenants) != tc.wantTenants {
				t.Fatalf("tenants after catch-up = %d, want %d", len(tenants), tc.wantTenants)
			}
			if err := p.ProjectCatchUp(ctx, restoredLog); err != nil {
				t.Fatalf("second catch up: %v", err)
			}
			tenants, err = dst.ListTenants(ctx)
			if err != nil {
				t.Fatalf("ListTenants after second catch-up: %v", err)
			}
			if len(tenants) != tc.wantTenants {
				t.Fatalf("second catch-up reapplied next event: tenants = %d, want %d", len(tenants), tc.wantTenants)
			}
		})
	}
}

func TestFullDRConcurrentMutationRestoresSingleEventCut(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL + NATS")
	}
	ctx := context.Background()
	src := newStore(t)
	srcLog := openLog(t)
	resetFullDRState(t, src)

	orch := orchestrator.NewOrchestrator(srcLog, src, orchestrator.NewOutbox(src))
	if _, err := orch.CreateOwner(ctx, tenantA, "workload", "baseline-before-cut", ""); err != nil {
		t.Fatalf("CreateOwner baseline: %v", err)
	}

	mutationAppended := make(chan struct{})
	allowMutationCommit := make(chan struct{})
	mutationDone := make(chan error, 1)
	go func() {
		mutationDone <- appendEventAndOutboxBeforeCommit(ctx, src, srcLog, mutationAppended, allowMutationCommit)
	}()
	select {
	case <-mutationAppended:
	case err := <-mutationDone:
		t.Fatalf("concurrent mutation ended before backup cut: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent mutation did not append before backup cut")
	}

	var (
		tx  *backup.PostgresStateSnapshot
		cut uint64
	)
	backupCutDone := make(chan error, 1)
	go func() {
		backupCutDone <- src.WithBackupWriteFence(ctx, func(ctx context.Context) error {
			var err error
			cut, err = srcLog.LastSequence(ctx)
			if err != nil {
				return fmt.Errorf("capture event cut: %w", err)
			}
			tx, err = backup.BeginPostgresStateSnapshot(ctx, src)
			if err != nil {
				return fmt.Errorf("begin backup snapshot: %w", err)
			}
			return nil
		})
	}()

	select {
	case err := <-backupCutDone:
		t.Fatalf("backup cut completed before the in-flight write committed (err=%v)", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(allowMutationCommit)
	if err := <-mutationDone; err != nil {
		t.Fatalf("concurrent mutation: %v", err)
	}
	if err := <-backupCutDone; err != nil {
		t.Fatalf("capture fenced backup cut: %v", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback(ctx)
		}
	}()
	if _, err := orch.CreateOwner(ctx, tenantA, "workload", "excluded-after-cut", ""); err != nil {
		t.Fatalf("CreateOwner excluded-after-cut: %v", err)
	}
	if err := insertOutboxRow(ctx, src, "excluded-after-cut"); err != nil {
		t.Fatalf("insert post-cut outbox row: %v", err)
	}

	var eventsBuf bytes.Buffer
	written, err := backup.WriteLogThrough(ctx, srcLog, &eventsBuf, cut)
	if err != nil {
		t.Fatalf("WriteLogThrough: %v", err)
	}
	if uint64(written) != cut { // #nosec G115 -- bounded fixture/corpus value packing inside a test (CWE-190)
		t.Fatalf("event backup wrote %d events, want cut sequence %d", written, cut)
	}
	var pgBuf bytes.Buffer
	exportSummary, err := backup.WritePostgresStateTx(ctx, tx, &pgBuf, cut)
	if err != nil {
		t.Fatalf("WritePostgresStateTx: %v", err)
	}
	if exportSummary.EventCutSequence != cut {
		t.Fatalf("postgres-state event cut = %d, want %d", exportSummary.EventCutSequence, cut)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("release backup snapshot: %v", err)
	}
	tx = nil

	dst := newStore(t)
	resetFullDRState(t, dst)
	restoredLog := openLog(t)
	if _, err := backup.RestoreLog(ctx, restoredLog, bytes.NewReader(eventsBuf.Bytes())); err != nil {
		t.Fatalf("RestoreLog: %v", err)
	}
	if err := projections.New(dst).Rebuild(ctx, restoredLog); err != nil {
		t.Fatalf("Rebuild from restored log: %v", err)
	}
	restoreSummary, err := backup.RestorePostgresState(ctx, dst, bytes.NewReader(pgBuf.Bytes()))
	if err != nil {
		t.Fatalf("RestorePostgresState: %v", err)
	}
	if restoreSummary.EventCutSequence != cut {
		t.Fatalf("restored postgres-state event cut = %d, want %d", restoreSummary.EventCutSequence, cut)
	}

	got := ownerNames(t, dst, tenantA)
	if !containsString(got, "baseline-before-cut") || !containsString(got, "included-before-cut") {
		t.Fatalf("owners after cut restore = %v, want baseline and included-before-cut", got)
	}
	if containsString(got, "excluded-after-cut") {
		t.Fatalf("owners after cut restore = %v, contains mutation after backup cut", got)
	}
	if got := outboxRowsByIdempotencyKey(t, dst, "full-dr-concurrent-outbox"); got != 1 {
		t.Fatalf("outbox rows restored for pre-cut mutation = %d, want 1", got)
	}
	if got := outboxRowsByIdempotencyKey(t, dst, "excluded-after-cut"); got != 0 {
		t.Fatalf("outbox rows restored for post-cut mutation = %d, want 0", got)
	}
}

func appendEventAndOutboxBeforeCommit(ctx context.Context, st *store.Store, log *events.Log, appended chan<- struct{}, allowCommit <-chan struct{}) error {
	return st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		payload, err := fullDROwnerCreatedPayload("00000000-0000-0000-0000-00000000d001", "included-before-cut")
		if err != nil {
			return err
		}
		ev, err := log.Append(ctx, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA, Data: payload})
		if err != nil {
			return err
		}
		if err := projections.New(st).ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if err := insertOutboxRowTx(ctx, tx, "full-dr-concurrent-outbox"); err != nil {
			return err
		}
		close(appended)
		<-allowCommit
		return nil
	})
}

func insertOutboxRow(ctx context.Context, st *store.Store, key string) error {
	return st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return insertOutboxRowTx(ctx, tx, key)
	})
}

func insertOutboxRowTx(ctx context.Context, tx pgx.Tx, key string) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts, next_attempt_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		tenantA, "webhook", []byte(`{"event":"concurrent"}`), key, "pending", 0, time.Now().UTC())
	return err
}

// resetFullDRState empties the tables a full-DR test seeds and restores, and
// empties them again when the test ends. The package shares one database and
// newStore's per-test reset does not cover these tables, so a full-DR fixture
// (a secret rotation schedule bound to the fixture's own tenant registration,
// application-secret epochs) would otherwise reach the next server-assembly test
// as foreign scheduler authority for the shared tenant (CI test slice: every
// Build after TestFullBackupRestoreIncludesPostgresState failed).
func resetFullDRState(t *testing.T, st *store.Store) {
	t.Helper()
	if err := truncateFullDRTables(st); err != nil {
		t.Fatalf("truncate independent DR tables: %v", err)
	}
	t.Cleanup(func() {
		if err := truncateFullDRTables(st); err != nil {
			t.Errorf("truncate independent DR tables after the test: %v", err)
		}
	})
}

func truncateFullDRTables(st *store.Store) error {
	tables := append([]string(nil), backup.RecoveredFromPostgresBackup...)
	sort.Strings(tables)
	_, err := st.SystemPool().Exec(context.Background(), "TRUNCATE "+quoteDRTables(tables)+" RESTART IDENTITY CASCADE")
	return err
}

func seedRecoveredFromPostgresTables(
	t *testing.T,
	st *store.Store,
	registrationID string,
	registrationSequence uint64,
) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	caID := "00000000-0000-0000-0000-00000000ca01"
	approvalResource := "identity:00000000-0000-0000-0000-00000000aa01"
	approvedTargetPayload := []byte(`{"fixture":"full-dr-approved-target"}`)
	approvedTargetRequestID := "00000000-0000-0000-0000-00000000a015"
	approvedTargetIntentDigest := "sha256:" + strings.Repeat("e", 64)
	rotationScheduleID := "00000000-0000-4000-8000-00000000a106"
	rotationDueAt := now.Add(-time.Minute).Truncate(time.Microsecond)
	rotationRunID := orchestrator.SecretRotationScheduleRunID(
		tenantA, registrationSequence, rotationScheduleID, rotationDueAt)
	rotationTickKey := "full-dr-idempotency"
	rotationTickBinding := strings.Repeat("7", 64)
	batchPayload, err := json.Marshal(projections.ApplicationSecretBatchImport{
		TenantEpoch: "00000000-0000-0000-0000-00000000a017", IdempotencyKeyDigest: strings.Repeat("a", 64),
		RequestBinding: strings.Repeat("e", 64), CommandEvidence: strings.Repeat("f", 64), Surface: "native",
		Items: []projections.ApplicationSecretBatchImportItem{{Name: "app/pending-batch", Sealed: []byte{0x01, 0x02}}},
	})
	if err != nil {
		t.Fatalf("marshal full-DR batch command: %v", err)
	}
	batchReceiptItems, err := json.Marshal([]store.ApplicationSecretImportItem{{
		Name: "app/db", Version: 1, CreatedAt: now, UpdatedAt: now,
	}})
	if err != nil {
		t.Fatalf("marshal full-DR batch receipt: %v", err)
	}
	approvedTargetApproval := fmt.Sprintf(
		`{"request_id":%q,"intent_digest":%q,"resource_kind":"code_signing","resource_id":"code_signing:full-dr","action":"sign","required_approvals":1}`,
		approvedTargetRequestID, approvedTargetIntentDigest,
	)
	caReleasePayload := []byte(fmt.Sprintf(
		`{"tenant_id":%q,"key_id":"00000000-0000-0000-0000-00000000a039","ceremony_id":"00000000-0000-0000-0000-00000000a037","dependent":{"class":"credential","id":"00000000-0000-0000-0000-00000000a040"}}`,
		tenantA))
	err = st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		statements := []struct {
			sql  string
			args []any
		}{
			// L3: white-label branding. A restore that lost it would silently show
			// this tenant's customers our product name instead of theirs.
			{`INSERT INTO tenant_branding (tenant_id, product_name, custom_domain) VALUES ($1, $2, $3)`, []any{tenantA, "AcmeTrust", "acme.example"}},
			// L4: silo placement and residency. An operator's placement decision,
			// never derived from the event log — a restore that lost it would
			// silently revert this tenant to the shared isolation default.
			{`INSERT INTO tenant_silos (tenant_id, slug, isolation_model, residency_zone, status) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "tenant-a", "silo", "eu-west", "active"}},
			// L2: provider billing meters. Not a log projection — usage is
			// counted from live activity and can never be replayed — so a
			// restore that lost them means the provider cannot invoice for the
			// period, and the coverage row is exactly what would have told them
			// the figure was short.
			{`INSERT INTO provider_usage_meters (tenant_id, meter, period_start, kind, value) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "certificates.issued", now.Truncate(time.Hour), "counter", int64(17)}},
			// Preserve the gap as well as the outer bounds; a restore must not
			// promote two separated observations into continuous coverage.
			{`INSERT INTO provider_usage_coverage (tenant_id, observed_from, observed_to, observed_ranges)
			  VALUES ($1, $2, $3, tstzmultirange(tstzrange($2, $4, '[)'), tstzrange($5, $3, '[)')))`,
				[]any{tenantA, now.Add(-time.Hour), now, now.Add(-40 * time.Minute), now.Add(-20 * time.Minute)}},
			// L2: a customer's cap. Losing it fails OPEN — the customer creates
			// freely again — which is the pre-durability defect a restore must
			// not reintroduce.
			{`INSERT INTO provider_tenant_quotas (tenant_id, max_certificates_stored, updated_by) VALUES ($1, $2, $3)`, []any{tenantA, 25, "full-dr-admin"}},
			// MSP-2: a customer's company in a billing target. Losing it stops
			// that customer's usage pushes until an operator remaps it.
			{`INSERT INTO provider_billing_companies (tenant_id, target_id, external_company_id, mapped_by, mapped_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "psa", "COMPANY-DR", "full-dr-admin", now}},
			// M4: a machine login token's single use. A restore that lost it
			// would re-admit the still-valid token once.
			{`INSERT INTO machine_credential_replays (tenant_id, method, key_digest, expires_at, used_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "oidc", "jti:" + strings.Repeat("b", 64), now.Add(10 * time.Minute), now}},
			// C0093: an attested workload's first-key binding. A restore that
			// lost it would let the same static proof bind a second key.
			{`INSERT INTO attested_proof_bindings (tenant_id, route, proof_key, key_binding, method) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "broker", strings.Repeat("d", 64), strings.Repeat("e", 64), "aws_iid"}},
			// N8: a Slack link code survives a full restore, so a code issued
			// before the backup is still single-use after it.
			{`INSERT INTO slack_one_time_codes (tenant_id, code_digest, purpose, subject, expires_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, strings.Repeat("c", 64), "link", "dr-operator", now.Add(10 * time.Minute)}},
			// M2: an Enterprise misuse finding, carried by the dump for a restore
			// that starts without the governance edition attached.
			{`INSERT INTO misuse_findings (tenant_id, finding_id, rule, credential_id, principal, source, window_start, observed_count, baseline, alerted, detected_at, event_sequence) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, []any{tenantA, "00000000-0000-0000-0000-00000000a0f1", "secret_read_burst", "00000000-0000-0000-0000-00000000a001", "ci", "10.0.0.0/24", now.Truncate(time.Hour), 64, 2, true, now, int64(1)}},
			// M2-L2: a tenant's misuse detection policy, carried the same way.
			{`INSERT INTO misuse_policies (tenant_id, normal_days, burst_floor, burst_factor, burst_lookback_days, hourly_alert_cap, set_by, updated_at, event_sequence) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, []any{tenantA, 5, 128, 6, 30, 40, "dr-operator", now, int64(1)}},
			// M2-L3: an open misuse incident, carried the same way.
			{`INSERT INTO misuse_incidents (tenant_id, incident_id, credential_id, principal, opened_by_finding, status, opened_at, event_sequence) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, []any{tenantA, "dr-misuse-incident", "dr-token", "svc-dr", "dr-misuse-incident", "open", now, int64(1)}},
			// L3: the provider's customer registry is the business-level source used
			// to list and manage tenants. It is not projected from the event log, so
			// a full restore must carry the actual slug, name, and lifecycle state.
			{`INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)`, []any{tenantA, "full-dr-customer", "Full DR Customer", "suspended", now.Add(-time.Hour), now}},
			// A186: the customer's binding names the template version it was
			// onboarded from; without it a restored Provider cannot read drift.
			{`INSERT INTO provider_tenant_template_bindings (tenant_id, template_id, version, digest, complete, results, applied_by, applied_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, []any{tenantA, "full-dr-template", 1, strings.Repeat("a", 64), true, `[]`, "full-dr-operator", now.Add(-time.Hour)}},
			// L4: the break-glass row is the regulator-facing two-person-consent
			// ledger. Restore the decision evidence, not merely an empty table.
			{`INSERT INTO provider_breakglass_grants (id, tenant_id, operator_id, operator_email, reason, requested_at, expires_at, consented_at, consented_by, consented_at_2, consented_by_2, use_count) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, []any{"full-dr-breakglass", tenantA, "full-dr-operator", "operator@example.test", "recovery drill", now.Add(-30 * time.Minute), now.Add(30 * time.Minute), now.Add(-20 * time.Minute), "approver-one", now.Add(-10 * time.Minute), "approver-two", 2}},
			{`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`, []any{"00000000-0000-0000-0000-00000000a001", tenantA, "full-dr-api-token-hash", "ci", []string{"owners:read"}, now.Add(time.Hour)}},
			{`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, subject_ref, scopes, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`, []any{"00000000-0000-0000-0000-00000000a023", tenantA, "full-dr-offboard-api-token-hash", "full-dr-pending-offboard", privacy.SubjectRef(tenantA, "full-dr-pending-offboard"), []string{"access:read"}, now.Add(time.Hour)}},
			// CloudTrail's shared account/Region permit is independent quota
			// state; a restore must retain the scheduled next lookup.
			{`INSERT INTO aws_honey_cloudtrail_slots (tenant_id, account_id, region, next_allowed_at)
			  VALUES ($1, $2, $3, $4)`, []any{tenantA, "123456789012", "us-east-1", now.Add(time.Minute)}},
			{`INSERT INTO agent_bootstrap_tokens (id, tenant_id, token_hash, allowed_identity, expires_at) VALUES ($1, $2, $3, $4, $5)`, []any{"00000000-0000-0000-0000-00000000a002", tenantA, "full-dr-bootstrap-hash", "edge-1", now.Add(time.Hour)}},
			// A3: the credential-redemption ledger must survive a restore intact.
			// It is the single-use gate, and nothing in the event log can rebuild
			// it — a restore that lost it would make every in-flight attempt
			// redeemable a second time.
			{`INSERT INTO agent_job_credential_redemptions (tenant_id, job_id, attempt, agent_id, binding, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`, []any{tenantA, int64(4242), 1, "00000000-0000-0000-0000-00000000a003", []byte("full-dr-redemption-binding"), now.Add(time.Hour)}},
			// D4/A1: the signed receipt ledger. It is not a log projection — no
			// projector rebuilds it — so a restore that lost it would lose the
			// record of what agents reported and what was refused.
			{`INSERT INTO agent_job_receipts (tenant_id, job_id, attempt, agent, kind, outcome, state, reason, signer_fingerprint, statement, signature, observed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, []any{tenantA, int64(4242), 1, "edge-relay-1", "connector.deploy", "executed", "verified", "", "full-dr-signer-fp", "full-dr-statement", "ZnVsbC1kci1zaWduYXR1cmU=", now}},
			{`INSERT INTO agent_job_attempt_bindings (tenant_id, job_id, attempt, agent_id, destination) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, int64(4242), 1, "b9445160-dbc6-48fa-9c13-f078943486a9", "connector.deploy"}},
			{`INSERT INTO agent_job_operator_releases (tenant_id, job_id, attempt, release_id, released_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, int64(4242), 1, "00000000-0000-0000-0000-00000000a0e1", now}},
			{`INSERT INTO agent_job_appliance_references (tenant_id, job_id, reference, recorded_attempt, recorded_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, int64(4242), "full-dr-ise-csr-id", 1, now}},
			{`INSERT INTO transit_keyrings (tenant_id, sealed, revision, updated_at) VALUES ($1, $2, $3, $4)`, []any{tenantA, []byte("full-dr-sealed-transit-keyring"), int64(1), now}},
			// A198: the deployment KEK's wrapped generation. One deployment-wide
			// row: without it, every data key a rotation moved would be
			// undecryptable after the restore.
			{`INSERT INTO installation_identity (singleton, install_id, created_at, clock_floor) VALUES (true, 'tci-0123456789abcdef0123456789abcdef', $1, $1) ON CONFLICT (singleton) DO NOTHING`, []any{now}},
			{`INSERT INTO own_ca_certificates (signer_handle, fingerprint, certificate, not_after) VALUES ('issuing-ca', $1, $2, $3)`, []any{strings.Repeat("ab", 32), []byte("full-dr-earlier-issuing-ca"), now.Add(365 * 24 * time.Hour)}},
			{`INSERT INTO deployment_kek_domain (singleton, domain_id, generation, wrapper_kind, wrapper_id, wrapped_kek, operator_tenant_id, last_transition_sequence, created_at, updated_at) VALUES (true, $1, 1, 'local_file', 'full-dr-wrapper', $2, $3, 1, $4, $4)`, []any{"00000000-0000-4000-8000-00000000a198", []byte("full-dr-wrapped-deployment-kek"), tenantA, now}},
			// C3: declared segments. Operator declarations that no replay
			// rebuilds — a restore that lost them would silently discard real
			// operator work and make an estate look unmeasured.
			{`INSERT INTO discovery_segments (tenant_id, id, name, ranges, staleness_hours, excluded, exclusion_reason, last_swept_at, last_swept_by, last_found_count) VALUES ($1, $2, $3, $4::text[], $5, $6, $7, $8, $9, $10)`, []any{tenantA, "00000000-0000-0000-0000-00000000a00d", "full-dr-dmz", []string{"10.0.1.0/24"}, 24, false, "", now, "full-dr-relay", 7}},
			{`INSERT INTO attestations (id, tenant_id, kind, evidence, verified_at) VALUES ($1, $2, $3, $4::jsonb, $5)`, []any{"00000000-0000-0000-0000-00000000a003", tenantA, "oidc", `{"issuer":"ci"}`, now}},
			{`INSERT INTO audit_checkpoints (tenant_id, boundary_seq, boundary_hash, record_count, archive_uri) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, int64(10), "full-dr-boundary", int64(3), "s3://archive/full-dr"}},
			{`INSERT INTO ca_authorities (id, tenant_id, common_name, kind, status, certificate_pem, serial, not_after, max_path_len, permitted_dns_names, ekus) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, []any{caID, tenantA, "Full DR Root", "root", "active", "-----BEGIN CERTIFICATE-----\nFULLDR\n-----END CERTIFICATE-----", "ca-01", now.Add(365 * 24 * time.Hour), 1, []string{"example.com"}, []string{"serverAuth"}}},
			{`INSERT INTO credentials (id, tenant_id, scope, ref, name, sealed) VALUES ($1, $2, $3, $4, $5, $6)`, []any{"00000000-0000-0000-0000-00000000a005", tenantA, "connector", "target-1", "password", []byte{0xaa, 0xbb}}},
			{`INSERT INTO crypto_assets (id, tenant_id, signature, kind, location, algorithm, key_bits, strength, quantum_vulnerable, out_of_policy, reasons) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, []any{"00000000-0000-0000-0000-00000000a006", tenantA, "tls:edge:ecdsa", "tls", "edge", "ECDSA-P256", 256, "strong", false, false, []string{"baseline"}}},
			{`INSERT INTO ct_log_checkpoints (tenant_id, log_url, next_index, updated_at) VALUES ($1, $2, $3, $4)`, []any{tenantA, "https://ct.example/log", int64(42), now}},
			{`INSERT INTO ct_watched_domains (id, tenant_id, domain) VALUES ($1, $2, $3)`, []any{"00000000-0000-0000-0000-00000000a007", tenantA, "example.com"}},
			{`INSERT INTO policy_version_tenant_locks (tenant_id) VALUES ($1)`, []any{tenantA}},
			// The PAM session is projected from its event; only its retry queue
			// belongs to the independent PostgreSQL backup.
			{`INSERT INTO pam_account_rotation_retries (tenant_id, session_id, attempts, next_attempt_at) VALUES ($1, $2, $3, $4)`, []any{tenantA, "00000000-0000-4000-8000-00000000a535", 2, now.Add(time.Minute)}},
			{`INSERT INTO deployment_target_revisions (tenant_id, target_id, revision_id, name, type, config, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`, []any{tenantA, "00000000-0000-0000-0000-00000000a008", "full-dr-revision-1", "edge", "kubernetes", `{"namespace":"prod"}`, true, now}},
			{`INSERT INTO deployment_targets (id, tenant_id, name, type, config, revision_id) VALUES ($1, $2, $3, $4, $5::jsonb, $6)`, []any{"00000000-0000-0000-0000-00000000a008", tenantA, "edge", "kubernetes", `{"namespace":"prod"}`, "full-dr-revision-1"}},
			{`INSERT INTO idempotency_keys
			        (tenant_id, key, status, request_binding, result, completed_at)
			  VALUES ($1, $2, 'completed', $3, $4, $5)`,
				[]any{tenantA, rotationTickKey, rotationTickBinding, []byte(`{"ok":true}`), now}},
			// A signed enrollment JWS already consumed this nonce. The event log
			// cannot reconstruct it, so full DR must keep the exact spent hash.
			{`INSERT INTO mdm_scep_nonce_fences (tenant_id, nonce_sha256, valid_until)
			  VALUES ($1, $2, $3)`,
				[]any{tenantA, crypto.SHA256Hex([]byte("full-dr-spent-mdm-scep-nonce")), now.Add(time.Hour)}},
			{`INSERT INTO issuance_approval_requests (tenant_id, resource, action, requester, required) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, approvalResource, "issue", "requester", 2}},
			{`INSERT INTO issuance_approvals (tenant_id, resource, action, approver, approved_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, approvalResource, "issue", "approver-1", now}},
			{`INSERT INTO notification_routing_policies (id, tenant_id, name, channels_by_severity, default_channels, created_at, updated_at) VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7)`, []any{"00000000-0000-0000-0000-00000000a012", tenantA, "expiry-default", `{"critical":["pagerduty","slack"],"low":["email"]}`, `["email"]`, now, now}},
			{`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts, next_attempt_at, receiver_pending_ids) VALUES ($1, $2, $3, $4, $5, $6, $7, ARRAY['26cedb75-2fce-4bc7-a134-a5db76e64f74'::uuid])`, []any{tenantA, "webhook", []byte(`{"event":"full-dr"}`), "full-dr-outbox", "pending", 1, now}},
			// A278-D1 (754) put pam_recording_uploads, the staged recording
			// chunks the outbox has not stored yet, in the backup set; full DR
			// carries one beside its outbox entry.
			{`INSERT INTO pam_recording_uploads (tenant_id, session_id, attempt, seq, ord, gateway_agent_id, sha256, sealed_sha256, chain, size, final, sealed, staged_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`, []any{tenantA, "00000000-0000-0000-0000-00000000a434", 1, 0, 0, "00000000-0000-0000-0000-00000000a435", strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64), 4, true, []byte("dr-1"), now}},
			{`INSERT INTO policy_bindings (id, tenant_id, name, policy, scope) VALUES ($1, $2, $3, $4, $5::jsonb)`, []any{"00000000-0000-0000-0000-00000000a009", tenantA, "default", "allow", `{"project":"prod"}`}},
			{`INSERT INTO privacy_subject_erasure_operations
			        (tenant_id, operation_id, request_binding, event_id, event_sequence,
			         subject_ref, requested_by_ref, reason, selectors, counts, erased_at)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11)`,
				[]any{
					tenantA, "full-dr-privacy-operation", "sha256:full-dr-request",
					"full-dr-privacy-event", int64(17), "subject:full-dr",
					"actor:full-dr", "approved erasure", `{}`, `{"owners":1}`, now,
				}},
			{`INSERT INTO privacy_subject_erasure_operations
			        (tenant_id, operation_id, request_binding, event_id, event_sequence,
			         subject_ref, requested_by_ref, reason, selectors, counts, erased_at)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11)`,
				[]any{
					tenantA, "full-dr-privacy-role-operation", "sha256:full-dr-role-request",
					"full-dr-privacy-role-event", int64(18),
					privacy.SubjectRef(tenantA, "full-dr-pending-role"),
					"actor:full-dr", "prior erasure", `{}`, `{}`, now,
				}},
			{`INSERT INTO secret_shares (tenant_id, token_sha256, share_id, sealed, expires_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "full-dr-token-hash", "full-dr-share", []byte{0xee, 0xff}, now.Add(time.Hour)}},
			{`INSERT INTO vault_cubbyhole (tenant_id, token_sha256, path, sealed, expires_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "full-dr-cubby-token", "scratch/note", []byte{0xcc, 0xbb}, now.Add(time.Hour)}},
			// A14: a completed static-provider rotation command is independent
			// PostgreSQL recovery state (its sealed predecessor and successor stay
			// under the tenant key domain); full DR must carry it across.
			{`INSERT INTO secret_static_rotation_commands
			        (tenant_id, id, tenant_epoch, provider, provider_type, secret_key, old_ref, new_ref, phase,
			         expected_version, result_version, restored_version, sealed_new, sealed_old, verify_mode, error,
			         idempotency_key_digest, request_binding, created_at, updated_at, terminal_at)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a029", "00000000-0000-0000-0000-00000000a017", "pg-main", "postgresql",
					"db/reporting", "role:old", "role:new", "completed", 1, 2, 0, []byte{0xa1, 0x4e}, []byte{0xa1, 0x4f}, "connected", "",
					"sha256:full-dr-static-rotation", "sha256:full-dr-static-binding", now, now, now}},
			// AUD-77: a crash fence and a completed mutation receipt are independent
			// PostgreSQL recovery state. They intentionally use different event IDs:
			// a completed command deletes its fence atomically, while an interrupted
			// command has a fence but no receipt yet.
			{`INSERT INTO application_secret_tenant_epochs (tenant_id, epoch_id, created_at)
			  VALUES ($1, $2, $3)`, []any{tenantA, "00000000-0000-0000-0000-00000000a017", now}},
			// AUD-106: a claimed due-edge receiver is independent PostgreSQL
			// authority. Full DR must retain it even though its schedule row is a
			// separately rebuilt event projection and may not exist at PG import.
			{`INSERT INTO secret_rotation_schedule_commands
			        (tenant_id, identity_version, tenant_registration_event_id,
			         tenant_registration_event_sequence,
			         schedule_id, run_id, due_at, provider, secret_key,
			         old_ref, interval_seconds, config_event_sequence,
			         tick_idempotency_key, tick_ordinal,
			         command_key, request_binding, terminal_event_id,
			         created_at, updated_at)
			  VALUES ($1, 3, $2, $3, $4, $5, $6, $7, $8, $9,
			          60, $10, $11, 1, $12, $13, $14, $15, $15)`,
				[]any{
					tenantA, registrationID, registrationSequence,
					rotationScheduleID, rotationRunID, rotationDueAt,
					"connector:ci", "rotation/full-dr", "version:1",
					registrationSequence + 1, rotationTickKey,
					orchestrator.SecretRotationScheduleCommandKey(rotationRunID), strings.Repeat("6", 64),
					orchestrator.SecretRotationScheduleRunEventID(rotationRunID), now,
				}},
			{`INSERT INTO application_secret_mutation_fences
			        (tenant_id, secret_name, operation, event_id, event_type,
			         schema_version, approval_required, request_binding,
			         command_payload, payload_sha256, event_time, actor, actor_subject_ref)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)`,
				[]any{
					tenantA, "app/pending", "create", "00000000-0000-0000-0000-00000000a013",
					projections.EventApplicationSecretCreated, projections.ApplicationSecretMutationSchemaVersion,
					false, strings.Repeat("a", 64), []byte(`{"fixture":"full-dr"}`),
					crypto.SHA256Hex([]byte(`{"fixture":"full-dr"}`)), now,
					`{"subject":"full-dr-secret-actor","roles":["auditor","operator"]}`,
					privacy.SubjectRef(tenantA, "full-dr-secret-actor"),
				}},
			// An interrupted import is a PostgreSQL-backed command plus a per-name
			// reservation. Restore both before the worker resumes the single event.
			{`INSERT INTO application_secret_import_batches
			        (tenant_id, event_id, tenant_epoch, request_binding, payload_sha256,
			         command_payload, actor, actor_subject_ref, event_time)
			  VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a018",
					"00000000-0000-0000-0000-00000000a017", strings.Repeat("e", 64),
					crypto.SHA256Hex(batchPayload), batchPayload,
					`{"subject":"full-dr-batch-actor","roles":["operator"]}`,
					privacy.SubjectRef(tenantA, "full-dr-batch-actor"), now}},
			{`INSERT INTO application_secret_import_name_fences (tenant_id, secret_name, event_id)
			  VALUES ($1, $2, $3)`,
				[]any{tenantA, "app/pending-batch", "00000000-0000-0000-0000-00000000a018"}},
			// AUD-77: approved certificate/code-signing first-command fences are
			// independent PostgreSQL recovery state until their target projection
			// commits. Full DR must not silently make a consumed grant unrecoverable.
			{`INSERT INTO approved_target_event_fences
			        (tenant_id, target_kind, command_key, request_binding,
			         approval_request_id, approval_intent_digest, event_id,
			         event_type, schema_version, event_time, event_payload,
			         payload_sha256, semantic_sha256, approval, claim_state)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, 'claimed')`,
				[]any{
					tenantA, store.ApprovedTargetCodeSigningCommand, "codesign-full-dr-fence",
					strings.Repeat("f", 64), approvedTargetRequestID, approvedTargetIntentDigest,
					"00000000-0000-0000-0000-00000000a016", projections.EventCodeSigningCommanded,
					projections.CodeSigningApprovalEventSchemaVersion, now, approvedTargetPayload,
					crypto.SHA256Hex(approvedTargetPayload), strings.Repeat("a", 64), approvedTargetApproval,
				}},
			{`INSERT INTO secret_store (id, tenant_id, name, sealed, version) VALUES ($1, $2, $3, $4, $5)`, []any{"00000000-0000-0000-0000-00000000a010", tenantA, "app/db", []byte{0xcc, 0xdd}, 1}},
			{`INSERT INTO secret_store_versions (tenant_id, name, version, sealed, written_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "app/db", 1, []byte{0xcc, 0xdd}, now}},
			// A236-L4: a deleted secret kept for restore crosses a full restore too.
			{`INSERT INTO secret_store_tombstones (tenant_id, name, version, created_at, deleted_at, deleted_event_id) VALUES ($1, $2, $3, $4, $5, $6)`, []any{tenantA, "app/old", 1, now, now, "00000000-0000-0000-0000-00000000a0b1"}},
			{`INSERT INTO secret_store_tombstone_versions (tenant_id, name, version, sealed, written_at) VALUES ($1, $2, $3, $4, $5)`, []any{tenantA, "app/old", 1, []byte{0xcc, 0xde}, now}},
			{`INSERT INTO application_secret_mutation_receipts
			        (tenant_id, event_id, semantic_sha256, request_binding,
			         secret_name, action, result_version, result_created_at,
			         result_updated_at, applied_at)
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				[]any{
					tenantA, "00000000-0000-0000-0000-00000000a014", strings.Repeat("c", 64),
					strings.Repeat("d", 64), "app/db", "create", 1, now, now, now,
				}},
			// A completed import has no pending command. The receipt is still
			// independent PostgreSQL state and must survive the restore cut.
			{`INSERT INTO application_secret_import_receipts
			        (tenant_id, event_id, semantic_sha256, request_binding, items, applied_at)
			  VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a019", strings.Repeat("f", 64),
					strings.Repeat("e", 64), string(batchReceiptItems), now}},
			// These completed authority receivers and immutable receipts cannot be
			// reconstructed from the event stream after a PostgreSQL restore.
			{`INSERT INTO ca_ceremony_cancel_commands
			        (tenant_id, ceremony_id, event_id, event_time, status)
			  VALUES ($1, $2, $3, $4, 'completed')`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a035", "00000000-0000-0000-0000-00000000a036", now}},
			{`INSERT INTO ca_ceremony_effect_commands
			        (tenant_id, ceremony_id, key_id, certificate_id, operation, event_id, event_time,
			         event_actor, actor_sha256, event_payload, payload_sha256)
			  VALUES ($1,$2,$3,$4,'release_managed_ca_leaf',$5,$6,$7,$8,$9,$10)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a037",
					"00000000-0000-0000-0000-00000000a039", "00000000-0000-0000-0000-00000000a040",
					"00000000-0000-0000-0000-00000000a038", now,
					[]byte(`{"subject":"full-dr-release-operator"}`),
					crypto.SHA256Hex([]byte(`{"subject":"full-dr-release-operator"}`)),
					caReleasePayload, crypto.SHA256Hex(caReleasePayload)}},
			{`INSERT INTO provider_suspend_commands
			        (tenant_id, event_id, event_time, status, projected_sequence)
			  VALUES ($1, $2, $3, 'completed', 5)`,
				[]any{tenantA, "full-dr-provider-suspend", now}},
			{`INSERT INTO workload_attester_trust_commands
			        (tenant_id, source_id, event_id, event_type, event_time,
			         binding_sha256, request_binding, target_disabled, status, projected_sequence)
			  VALUES ($1, $2, $3, 'workload.attester_trust_source.revoked', $4,
			          $5, $6, true, 'completed', 6)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a029", "00000000-0000-0000-0000-00000000a030",
					now, strings.Repeat("a", 64), strings.Repeat("b", 64)}},
			{`INSERT INTO workload_attester_trust_receipts
			        (tenant_id, event_id, source_id, event_type,
			         request_binding, binding_sha256, projected_sequence)
			  VALUES ($1, $2, $3, 'workload.attester_trust_source.revoked', $4, $5, 6)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a030", "00000000-0000-0000-0000-00000000a029",
					strings.Repeat("b", 64), strings.Repeat("a", 64)}},
			{`INSERT INTO identity_terminal_commands
			        (tenant_id, identity_id, event_id, event_type, event_time,
			         event_schema_version, request_binding, target_state, status, projected_sequence)
			  VALUES ($1, $2, $3, 'identity.retired', $4, 2, $5, 'retired', 'completed', 7)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a031", "00000000-0000-0000-0000-00000000a032",
					now, strings.Repeat("c", 64)}},
			{`INSERT INTO identity_terminal_receipts
			        (tenant_id, event_id, identity_id, event_type, request_binding,
			         payload_sha256, target_state, projected_sequence)
			  VALUES ($1, $2, $3, 'identity.retired', $4, $5, 'retired', 7)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a032", "00000000-0000-0000-0000-00000000a031",
					strings.Repeat("c", 64), strings.Repeat("d", 64)}},
			{`INSERT INTO certificate_revocation_authority_commands
			        (tenant_id, event_id, event_type, event_time,
			         event_schema_version, request_binding, status, projected_sequence)
			  VALUES ($1, $2, 'certificate.revoked', $3, 1, $4, 'completed', 8)`,
				[]any{tenantA, "00000000-0000-0000-0000-00000000a033", now, strings.Repeat("e", 64)}},
			{`INSERT INTO certificate_revocation_authority_fences
			        (tenant_id, ca_id, serial, fingerprint, event_id, status, projected_sequence)
			  VALUES ($1, $2, 'full-dr-revoked-serial', $3, $4, 'completed', 8)`,
				[]any{tenantA, caID, strings.Repeat("f", 64), "00000000-0000-0000-0000-00000000a033"}},
			{`INSERT INTO ssh_keys (id, tenant_id, fingerprint, key_type, comment, source, location, standing_access, orphaned) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, []any{"00000000-0000-0000-0000-00000000a011", tenantA, "SHA256:fulldr", "ssh-ed25519", "edge", "authorized_keys", "/home/app/.ssh/authorized_keys", true, false}},
		}
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				return fmt.Errorf("seed %s: %w", stmt.sql, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed independent PostgreSQL tables: %v", err)
	}
	// A closed rewrap gate is owner-written and belongs to independent PostgreSQL
	// state. Seed it after the app-role epoch transaction has committed.
	if err := st.WithTenantProjection(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO application_secret_rewrap_gates
			(tenant_id,tenant_epoch,operation_id,operation_kind,rewrap_in_progress,v2_required)
			VALUES ($1,$2,$3,'migrate',false,false)`, tenantA,
			"00000000-0000-0000-0000-00000000a017", "00000000-0000-0000-0000-00000000a047")
		return err
	}); err != nil {
		t.Fatalf("seed owner-written rewrap gate: %v", err)
	}
	// OIDC logout receipts belong to the fixed auth partition, not the tenant
	// that consumed the browser session. Exercise that RLS scope in the DR cut.
	if err := st.WithTenantProjection(ctx, "00000000-0000-0000-0000-000000000002", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO oidc_logout_receipts
			(tenant_id, provider_hash, jti_hash, assertion_hash, global_subject_hash,
			 logout_iat, token_exp, completed_at, revoked_sessions)
			VALUES ($1, $2, $3, $4, $5, 100, 200, $6, 1)`,
			"00000000-0000-0000-0000-000000000002", strings.Repeat("1", 64),
			strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64), now)
		return err
	}); err != nil {
		t.Fatalf("seed fixed-partition OIDC logout receipt: %v", err)
	}
	// A crash can leave this first-writer command durable before publication.
	// Seed it through the production claim rather than inserting a synthetic
	// row, so the DR fixture exercises the same lock and payload validation.
	payload, err := json.Marshal(projections.APITokenRevoked{
		ID: "00000000-0000-0000-0000-00000000a001", Reason: "full DR pending command", RevokedBy: "full-dr-admin",
	})
	if err != nil {
		t.Fatalf("marshal pending API-token revocation: %v", err)
	}
	command := store.APITokenRevocationCommand{
		TenantID: tenantA, TokenID: "00000000-0000-0000-0000-00000000a001",
		Event: events.Event{
			ID: "00000000-0000-0000-0000-00000000a020", Type: projections.EventAPITokenRevoked,
			TenantID: tenantA, SchemaVersion: events.DefaultSchemaVersion,
			Time: now.Truncate(time.Microsecond), Data: payload,
		},
	}
	if _, created, err := st.ClaimAPITokenRevocationCommand(ctx, command); err != nil || !created {
		t.Fatalf("seed pending API-token revocation command: created=%t err=%v", created, err)
	}
	methodPayload, err := json.Marshal(projections.MachineAuthMethodOverride{
		Name: "full-dr-token", UpdatedBy: "full-dr-admin",
	})
	if err != nil {
		t.Fatalf("marshal pending machine-auth disable: %v", err)
	}
	methodCommand := store.MachineAuthMethodCommand{
		TenantID: tenantA, MethodName: "full-dr-token", TargetDisabled: true,
		Event: events.Event{
			ID: "00000000-0000-0000-0000-00000000a021", Type: projections.EventMachineAuthMethodDisabled,
			TenantID: tenantA, SchemaVersion: events.DefaultSchemaVersion,
			Time: now.Truncate(time.Microsecond), Data: methodPayload,
		},
	}
	if _, created, err := st.ClaimMachineAuthMethodCommand(ctx, methodCommand); err != nil || !created {
		t.Fatalf("seed pending machine-auth disable command: created=%t err=%v", created, err)
	}
	// The offboard event has not been appended. The PostgreSQL command alone
	// must deny the existing bearer and survive full DR with its exact payload.
	offboardCommand, revokedCount, created, err := st.ClaimTenantMemberOffboardCommand(ctx,
		tenantA, "full-dr-pending-offboard", func(count int) (events.Event, error) {
			payload, marshalErr := json.Marshal(projections.TenantMemberOffboarded{
				Subject: "full-dr-pending-offboard", Reason: "full DR pending command",
				OffboardedBy: "full-dr-admin", RevokedTokenCount: count,
			})
			if marshalErr != nil {
				return events.Event{}, marshalErr
			}
			return events.Event{
				ID: "00000000-0000-0000-0000-00000000a022", Type: projections.EventTenantMemberOffboarded,
				TenantID: tenantA, SchemaVersion: 1, Time: now.Truncate(time.Microsecond), Data: payload,
			}, nil
		})
	if err != nil || !created || offboardCommand.Status != "pending" || revokedCount != 1 {
		t.Fatalf("seed pending member offboard command: command=%+v count=%d created=%t err=%v",
			offboardCommand, revokedCount, created, err)
	}
	rolePayload, err := json.Marshal(projections.TenantMemberUpserted{
		Subject: "full-dr-pending-role", Roles: []string{"viewer"}, Source: "manual",
	})
	if err != nil {
		t.Fatalf("marshal pending member role update: %v", err)
	}
	roleEvent := events.Event{
		ID: "00000000-0000-0000-0000-00000000a028", Type: projections.EventTenantMemberUpserted,
		TenantID: tenantA, SchemaVersion: 1, Time: now.Truncate(time.Microsecond), Data: rolePayload,
	}
	if command, created, err := st.ClaimTenantMemberUpsertCommand(
		ctx, tenantA, "full-dr-pending-role", roleEvent, false,
	); err != nil || !created || command.Status != "pending" {
		t.Fatalf("seed pending member role command: command=%+v created=%t err=%v", command, created, err)
	}
	// An agent authority decision can survive the database cut before its event
	// append. Both command kinds must return with their exact payload and keep
	// denying the old agent certificate while the read projections are stale.
	agentRemovals := []struct {
		agentID, eventID, kind, serial, eventType string
		payload                                   any
	}{
		{
			agentID: "00000000-0000-0000-0000-00000000a024",
			eventID: "00000000-0000-0000-0000-00000000a025",
			kind:    "offboard", eventType: projections.EventAgentOffboarded,
			payload: projections.AgentOffboarded{
				ID: "00000000-0000-0000-0000-00000000a024", Agent: "full-dr-agent-offboard",
				Reason: "full DR pending offboard",
			},
		},
		{
			agentID: "00000000-0000-0000-0000-00000000a026",
			eventID: "00000000-0000-0000-0000-00000000a027",
			kind:    "cert", serial: "full-dr-agent-serial", eventType: projections.EventAgentCertRevoked,
			payload: projections.AgentCertRevoked{
				ID: "00000000-0000-0000-0000-00000000a026", Agent: "full-dr-agent-cert",
				Serial: "full-dr-agent-serial", Reason: "full DR pending certificate revocation",
				RevokedAt: now.Truncate(time.Microsecond),
			},
		},
	}
	for _, removal := range agentRemovals {
		payload, err := json.Marshal(removal.payload)
		if err != nil {
			t.Fatalf("marshal pending %s agent removal: %v", removal.kind, err)
		}
		command := store.AgentRemovalCommand{
			TenantID: tenantA, AgentID: removal.agentID, Kind: removal.kind, Serial: removal.serial,
			Event: events.Event{
				ID: removal.eventID, Type: removal.eventType, TenantID: tenantA,
				SchemaVersion: events.DefaultSchemaVersion, Time: now.Truncate(time.Microsecond), Data: payload,
			},
		}
		if _, created, err := st.ClaimAgentRemovalCommand(ctx, command); err != nil || !created {
			t.Fatalf("seed pending %s agent removal: created=%t err=%v", removal.kind, created, err)
		}
	}
	// AUD-58 moved Provider workforce identities and grants into one fixed,
	// FORCE-RLS authority partition. They are not customer-owned rows, so seed
	// the DR drill through the same owner-role projection boundary that receives
	// immutable Provider events. A customer-scoped transaction must not be able
	// to forge or even see this authority.
	if err := st.WithTenantProjection(ctx, store.ZeroUUID, func(tx pgx.Tx) error {
		// Core restores the independent Provider snapshot before an EE projector
		// is attached. Preserve completion identity and unresolved upgrade state,
		// not just the authority rows or their counts.
		if _, err := tx.Exec(ctx, `INSERT INTO provider_authority_projection_receipts
			(tenant_id, event_sequence, event_id, event_digest) VALUES ($1, $2, $3, $4)`,
			store.ZeroUUID, int64(77), "full-dr-provider-authority", strings.Repeat("7", 64),
		); err != nil {
			return fmt.Errorf("seed Provider completion receipt: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_authority_projection_state
			(tenant_id, needs_rebuild) VALUES ($1, true)`, store.ZeroUUID); err != nil {
			return fmt.Errorf("seed Provider upgrade uncertainty: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_operators
			(tenant_id, id, external_id, user_name, email, display_name, role, active, source, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
			store.ZeroUUID, "full-dr-operator", "scim-full-dr-operator", "operator@example.test",
			"operator@example.test", "Full DR Operator", "admin", true, "scim:full-dr", now,
		); err != nil {
			return fmt.Errorf("seed Provider operator authority: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_roles
			(tenant_id, name, description, permissions, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`,
			store.ZeroUUID, "full-dr-provisioner", "Full DR custom role", []string{"tenants:provision"}, "full-dr-operator", now,
		); err != nil {
			return fmt.Errorf("seed Provider custom role: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_tenant_templates
			(tenant_id, template_id, version, name, baseline, digest, recorded_by, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			store.ZeroUUID, "full-dr-template", 1, "Full DR template", `{}`, strings.Repeat("a", 64), "full-dr-operator", now.Add(-2*time.Hour),
		); err != nil {
			return fmt.Errorf("seed Provider tenant template: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_operator_delegations
			(tenant_id, operator_id, customer_tenant_id, operation, granted_by, granted_at, source, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			store.ZeroUUID, "full-dr-operator", tenantA, "suspend", "full-dr-admin", now,
			"provider_access_api", now.Add(time.Hour),
		); err != nil {
			return fmt.Errorf("seed Provider delegation authority: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO provider_operator_grant_episodes
			(tenant_id, grant_event_id, operator_id, customer_tenant_id, operation,
			 source, granted_by, granted_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			store.ZeroUUID, "full-dr-provider-grant-event", "full-dr-operator", tenantA,
			"suspend", "provider_access_api", "full-dr-admin", now, now.Add(time.Hour),
		); err != nil {
			return fmt.Errorf("seed Provider grant episode authority: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("seed fixed-partition Provider authority: %v", err)
	}
	// Cursor/tick receipt columns are deliberately unavailable to trstctl_app.
	// Seed this trusted DR fixture through the same narrow owner-role boundary as
	// the production tick state machine, using a coherent terminal receiver.
	terminalTickBody := fmt.Sprintf(
		`{"ran":0,"scanned":1,"runs":[],"deferred":[{"schedule_id":%q,"reason":"approval_pending","due_at":%q}],"run_limit_reached":false,"scan_limit_reached":false,"complete":true,"partial":false}`,
		rotationScheduleID, rotationDueAt.Format(time.RFC3339Nano),
	)
	if err := st.WithTenantProjection(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`INSERT INTO secret_rotation_schedule_scan_cursors
			        (tenant_id, after_schedule_id, generation, updated_at)
			 VALUES ($1, $2, 500, $3)`, tenantA, rotationScheduleID, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO secret_rotation_schedule_ticks
			        (tenant_id, identity_version, tenant_registration_event_id,
			         tenant_registration_event_sequence,
			         idempotency_key, request_binding, due_through,
			         start_schedule_id, after_schedule_id, phase, ran, scanned, snapshot_count, receipt,
			         owner_token, owner_generation, terminal_http_status,
			         terminal_body, created_at, updated_at, completed_at)
			 VALUES ($1, 3, $2, $3, $4, $5, $6, $7, $7, 'terminal', 0, 1, 1, $8::jsonb,
			         '', 1, 200, $9, $10, $10, $10)`,
			tenantA, registrationID, registrationSequence,
			rotationTickKey, rotationTickBinding, rotationDueAt,
			rotationScheduleID, terminalTickBody, []byte(terminalTickBody), now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO secret_rotation_schedule_tick_rows
			        (tenant_id, identity_version, tenant_registration_event_id,
			         tenant_registration_event_sequence, idempotency_key, ordinal,
			         schedule_id, due_at, provider, secret_key, old_ref,
			         interval_seconds, config_event_sequence)
			 VALUES ($1, 3, $2, $3, $4, 1, $5, $6, 'connector:ci',
			         'rotation/full-dr', 'version:1', 60, $7)`,
			tenantA, registrationID, registrationSequence, rotationTickKey,
			rotationScheduleID, rotationDueAt, registrationSequence+1)
		return err
	}); err != nil {
		t.Fatalf("seed protected scheduler recovery authority: %v", err)
	}
	// A retained quarantine marker is independent PostgreSQL admission state.
	// This fixture tests its backup/restore path; the historical replay suite
	// separately proves why a poisoned event creates the marker.
	if err := st.RecordProjectionTenantQuarantine(ctx, tenantA, registrationSequence, "nul_text"); err != nil {
		t.Fatalf("seed durable projection quarantine: %v", err)
	}
	if err := st.HoldTenantErasure(ctx, tenantA, registrationID, registrationSequence, "core records"); err != nil {
		t.Fatalf("seed a waiting erasure: %v", err)
	}
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO federation_peer_checkpoints (peer_id, source_seq, updated_at) VALUES ($1, $2, $3)`, "full-dr-peer", int64(42), now); err != nil {
		t.Fatalf("seed federation_peer_checkpoints: %v", err)
	}
}

func recoveredTableCounts(t *testing.T, st *store.Store) map[string]int {
	t.Helper()
	ctx := context.Background()
	counts := make(map[string]int, len(backup.RecoveredFromPostgresBackup))
	for _, table := range backup.RecoveredFromPostgresBackup {
		var n int
		if err := st.SystemPool().QueryRow(ctx, "SELECT count(*) FROM "+quoteDRTable(table)).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts[table] = n
	}
	return counts
}

type recoveredProviderState struct {
	Slug               string
	Name               string
	Status             string
	OperatorID         string
	OperatorUser       string
	OperatorSource     string
	OperatorActive     bool
	DelegatedOperation string
	DelegationSource   string
	GrantEventID       string
	GrantSource        string
	Reason             string
	FirstApprover      string
	SecondApprover     string
	BreakGlassUseCount int
	ReceiptSequence    int64
	ReceiptEventID     string
	ReceiptDigest      string
	NeedsRebuild       bool
}

func providerRecoveryState(t *testing.T, st *store.Store) recoveredProviderState {
	t.Helper()
	var got recoveredProviderState
	err := st.SystemPool().QueryRow(context.Background(),
		`SELECT tenant.slug, tenant.name, tenant.status,
		        operator.id, operator.user_name, operator.source, operator.active,
		        delegation.operation, delegation.source,
		        episode.grant_event_id, episode.source,
		        bg.reason, bg.consented_by,
		        COALESCE(bg.consented_by_2, ''), bg.use_count,
		        receipt.event_sequence, receipt.event_id, receipt.event_digest,
		        projection_state.needs_rebuild
		   FROM provider_tenants AS tenant
		   JOIN provider_breakglass_grants AS bg ON bg.tenant_id = tenant.tenant_id
		   JOIN provider_operators AS operator
		     ON operator.tenant_id = $3 AND operator.id = bg.operator_id
		   JOIN provider_operator_delegations AS delegation
		     ON delegation.tenant_id = $3
		    AND delegation.operator_id = operator.id
		    AND delegation.customer_tenant_id = tenant.tenant_id::text
		   JOIN provider_operator_grant_episodes AS episode
		     ON episode.tenant_id = $3
		    AND episode.operator_id = delegation.operator_id
		    AND episode.customer_tenant_id = delegation.customer_tenant_id
		    AND episode.operation = delegation.operation
		    AND episode.grant_event_id = 'full-dr-provider-grant-event'
		   JOIN provider_authority_projection_receipts AS receipt
		     ON receipt.tenant_id = $3 AND receipt.event_sequence = 77
		   JOIN provider_authority_projection_state AS projection_state
		     ON projection_state.tenant_id = $3
		  WHERE tenant.tenant_id = $1 AND bg.id = $2`,
		tenantA, "full-dr-breakglass", store.ZeroUUID).Scan(
		&got.Slug, &got.Name, &got.Status,
		&got.OperatorID, &got.OperatorUser, &got.OperatorSource, &got.OperatorActive,
		&got.DelegatedOperation, &got.DelegationSource,
		&got.GrantEventID, &got.GrantSource, &got.Reason,
		&got.FirstApprover, &got.SecondApprover, &got.BreakGlassUseCount,
		&got.ReceiptSequence, &got.ReceiptEventID, &got.ReceiptDigest, &got.NeedsRebuild,
	)
	if err != nil {
		t.Fatalf("read provider recovery state: %v", err)
	}
	return got
}

func outboxRowsByIdempotencyKey(t *testing.T, st *store.Store, key string) int {
	t.Helper()
	var n int
	if err := st.SystemPool().QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
		tenantA, key).Scan(&n); err != nil {
		t.Fatalf("count outbox rows for %s: %v", key, err)
	}
	return n
}

func fullDROwnerCreatedPayload(id, name string) ([]byte, error) {
	return json.Marshal(projections.OwnerCreated{ID: id, Kind: "workload", Name: name})
}

func quoteDRTables(tables []string) string {
	quoted := make([]string, 0, len(tables))
	for _, table := range tables {
		quoted = append(quoted, quoteDRTable(table))
	}
	return strings.Join(quoted, ", ")
}

func quoteDRTable(table string) string {
	for _, r := range table {
		if r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			panic("unsafe backup table name in test: " + table)
		}
	}
	return `"` + table + `"`
}

func assertFullDRRemoteDeliveryRetained(t *testing.T, st *store.Store) {
	t.Helper()
	var tokens []string
	if err := st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT receiver_pending_ids::text[] FROM outbox WHERE tenant_id=$1 AND idempotency_key='full-dr-outbox'`, tenantA).Scan(&tokens)
	}); err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0] != "26cedb75-2fce-4bc7-a134-a5db76e64f74" {
		t.Fatalf("DR lost original remote delivery identity: %v", tokens)
	}
	if err := st.RequireTenantAgentWorkQuiescent(t.Context(), tenantA); !errors.Is(err, store.ErrTenantServiceBusy) {
		t.Fatalf("DR turned remote uncertainty into lifecycle permission: %v", err)
	}
}
