// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
)

func TestArchivedEventRecoveryUsesExactIdentityAcrossColdRestart(t *testing.T) {
	ctx := context.Background()
	const dedupe = 100 * time.Millisecond
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := eventstest.OpenFixture(ctx, cfg, events.WithDuplicateWindowForTesting(dedupe))
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "11111111-1111-1111-1111-111111111111"
	if _, err := log.Append(ctx, events.Event{ID: "retained-record", TenantID: tenant, Type: "test.retained"}); err != nil {
		t.Fatal(err)
	}
	checkpoint := audit.Checkpoint{
		TenantID: tenant, BoundarySeq: 1, BoundaryHash: "checkpoint-head",
		RecordCount: 1, ArchiveURI: "local://signed-segment",
	}
	worker := &RetentionWorker{log: log}
	if err := worker.ensureArchivedEvent(ctx, checkpoint, ""); err != nil {
		t.Fatal(err)
	}
	var archived events.Event
	if err := log.Replay(ctx, 1, func(ev events.Event) error {
		if ev.Type == audit.EventTypeArchived {
			archived = ev
		}
		return nil
	}); err != nil || archived.ID == "" {
		t.Fatalf("find archived fixture: %+v, %v", archived, err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := eventstest.OpenFixture(ctx, cfg, events.WithDuplicateWindowForTesting(dedupe))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	worker.log = reopened
	if err := worker.ensureArchivedEvent(ctx, checkpoint, ""); err != nil {
		t.Fatalf("cold recovery appended duplicate: %v", err)
	}
	if head, err := reopened.LastSequence(ctx); err != nil || head != archived.Sequence {
		t.Fatalf("cold recovery head = %d, %v; want %d", head, err, archived.Sequence)
	}
	time.Sleep(4 * dedupe)
	conflicting := audit.ArchivedEvent{
		Count: checkpoint.RecordCount, BoundaryRef: audit.ArchivedBoundaryRef(tenant, checkpoint.BoundarySeq),
		BoundaryHash: checkpoint.BoundaryHash, ArchiveURI: "local://different-segment",
		SourceHistoryRetained: true,
	}
	data, err := json.Marshal(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Append(ctx, events.Event{
		ID: archived.ID, Type: audit.EventTypeArchived, TenantID: tenant,
		SchemaVersion: audit.ArchivedEventRefSchemaVersion, Data: data,
	}); err != nil {
		t.Fatal(err)
	}
	if err := worker.ensureArchivedEvent(ctx, checkpoint, ""); !errors.Is(err, events.ErrConflictingEventIdentity) {
		t.Fatalf("conflicting retained archive identity was accepted: %v", err)
	}
}

// C0543: a checkpoint's archived event names its boundary and carries its
// identity by the tenant's keyed reference, never the stream sequence that
// counts every tenant's events. An event a replica before this change wrote
// (version 2, raw sequence, legacy identity) is the same checkpoint: the
// worker recognizes it and appends nothing.
func TestArchivedEventNamesItsBoundaryByReferenceC0543(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenant = "11111111-1111-1111-1111-111111111111"
	if _, err := log.Append(ctx, events.Event{ID: "c0543-record", TenantID: tenant, Type: "test.retained"}); err != nil {
		t.Fatal(err)
	}
	checkpoint := audit.Checkpoint{
		TenantID: tenant, BoundarySeq: 1, BoundaryHash: "checkpoint-head",
		RecordCount: 1, ArchiveURI: "local://signed-segment",
	}
	worker := &RetentionWorker{log: log}
	if err := worker.ensureArchivedEvent(ctx, checkpoint, ""); err != nil {
		t.Fatal(err)
	}
	var archived []events.Event
	collect := func() {
		archived = nil
		if err := log.Replay(ctx, 1, func(ev events.Event) error {
			if ev.Type == audit.EventTypeArchived {
				archived = append(archived, ev)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	collect()
	if len(archived) != 1 || archived[0].SchemaVersion != audit.ArchivedEventRefSchemaVersion {
		t.Fatalf("archived events = %d (version %d), want one at version %d", len(archived), archived[0].SchemaVersion, audit.ArchivedEventRefSchemaVersion)
	}
	var payload audit.ArchivedEvent
	if err := json.Unmarshal(archived[0].Data, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.BoundaryRef == checkpoint.BoundarySeq {
		t.Fatal("the event carries the raw boundary sequence")
	}
	if raw, ok := payload.Boundary(tenant, archived[0].SchemaVersion); !ok || raw != checkpoint.BoundarySeq {
		t.Fatalf("the event's boundary resolves to (%d, %v), want %d", raw, ok, checkpoint.BoundarySeq)
	}
	legacyIdentity := "audit-archive-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s\x00%d\x00%s\x00%s",
		checkpoint.TenantID, checkpoint.BoundarySeq, checkpoint.BoundaryHash, checkpoint.ArchiveURI)))
	if archived[0].ID == legacyIdentity {
		t.Fatal("the event identity is derived from the raw boundary sequence")
	}

	// A retained version 2 event (raw boundary, legacy identity) is the same
	// checkpoint under another tenant-visible shape: recognized, not duplicated.
	legacyCheckpoint := audit.Checkpoint{
		TenantID: tenant, BoundarySeq: 1, BoundaryHash: "legacy-head",
		RecordCount: 1, ArchiveURI: "local://legacy-segment",
	}
	legacyData, err := json.Marshal(audit.ArchivedEvent{
		Count: legacyCheckpoint.RecordCount, BoundaryRef: legacyCheckpoint.BoundarySeq,
		BoundaryHash: legacyCheckpoint.BoundaryHash, ArchiveURI: legacyCheckpoint.ArchiveURI, SourceHistoryRetained: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyID := "audit-archive-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s\x00%d\x00%s\x00%s",
		legacyCheckpoint.TenantID, legacyCheckpoint.BoundarySeq, legacyCheckpoint.BoundaryHash, legacyCheckpoint.ArchiveURI)))
	if _, err := log.Append(ctx, events.Event{ID: legacyID, Type: audit.EventTypeArchived, TenantID: tenant,
		SchemaVersion: audit.ArchivedEventSchemaVersion, Data: legacyData}); err != nil {
		t.Fatal(err)
	}
	before := len(archived) + 1
	if err := worker.ensureArchivedEvent(ctx, legacyCheckpoint, ""); err != nil {
		t.Fatalf("a retained version 2 event for the checkpoint was refused: %v", err)
	}
	collect()
	if len(archived) != before {
		t.Fatalf("archived events = %d, want %d: the worker appended a second event for one checkpoint", len(archived), before)
	}
}
