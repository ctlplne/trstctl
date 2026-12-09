// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"bytes"
	"context"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/orchestrator"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
	"trstctl.com/trstctl/internal/tenantview"
)

func openWorkerSource(t *testing.T) (*corestore.Store, *events.Log) {
	t.Helper()
	st := workerDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, _ := source.Open(t, pcasstore.AuthorityProjectionOptions(st)...)
	if err := coreorch.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), tenantA, "Succession customer", "register"); err != nil {
		t.Fatal(err)
	}
	return st, log
}

// C0543 (M0067): a queued KEM re-wrap request names its inventory snapshot by
// the tenant's keyed reference. The worker resolves it to the raw position only
// to bound the re-wrap, records a version 2 request event whose bytes do not
// carry the raw position, and still reads a request an older replica queued
// with the raw position (keeping a request event that replica already recorded
// in its version 1 form and digest).
func TestKEMRewrapRequestBindsTheInventoryByReference(t *testing.T) {
	ctx := context.Background()
	cs, log := openWorkerSource(t)
	worker := orchestrator.NewBreadthWorker(cs, nil, log)
	stages := []string{"default"}
	const raw = uint64(7_654_321)
	ref := projections.EventSequenceRef(tenantA, raw)
	if ref == 0 || ref == raw {
		t.Fatalf("fixture: reference %d for %d", ref, raw)
	}
	requestEvent := func(id string) events.Event {
		t.Helper()
		ev, found, err := log.EventByID(ctx, succession.KEMRewrapRequestEventID(tenantA, id))
		if err != nil || !found {
			t.Fatalf("request event %s: found=%v err=%v", id, found, err)
		}
		return ev
	}
	rawNumber := []byte(`"inventory_sequence":` + strconv.FormatUint(raw, 10))

	t.Run("reference payload", func(t *testing.T) {
		const id = "bind-ref"
		digest, inventory, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-ref", 1, stages, id, ref, false)
		if err != nil || inventory != raw {
			t.Fatalf("bound inventory = %d, err = %v; want the raw position %d", inventory, err, raw)
		}
		ev := requestEvent(id)
		decoded, err := succession.Decode(ev)
		if err != nil {
			t.Fatal(err)
		}
		v2, ok := decoded.(succession.KEMRewrapRequestedV2)
		if !ok || ev.SchemaVersion != succession.KEMRewrapRequestedSchemaV2 || v2.InventoryRef != ref || !bytes.Equal(v2.RequestDigest, digest) {
			t.Fatalf("request event = %+v (schema %d), want version 2 carrying reference %d and the bound digest", decoded, ev.SchemaVersion, ref)
		}
		if bytes.Contains(ev.Data, rawNumber) {
			t.Fatalf("the raw position is in the event bytes: %s", ev.Data)
		}
		// Replay of the same queued request is the same event.
		if again, _, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-ref", 1, stages, id, ref, false); err != nil || !bytes.Equal(again, digest) {
			t.Fatalf("replay: digest equal=%v err=%v", bytes.Equal(again, digest), err)
		}
	})

	t.Run("raw payload from an older replica, no event yet", func(t *testing.T) {
		const id = "bind-raw-new"
		digest, inventory, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-raw", 1, stages, id, raw, false)
		if err != nil || inventory != raw {
			t.Fatalf("bound inventory = %d, err = %v; want %d", inventory, err, raw)
		}
		ev := requestEvent(id)
		if ev.SchemaVersion != succession.KEMRewrapRequestedSchemaV2 || bytes.Contains(ev.Data, rawNumber) {
			t.Fatalf("a raw position reached a new event: schema %d, %s", ev.SchemaVersion, ev.Data)
		}
		// The digest is the one the version 2 request carries, so the event the
		// API would have recorded for the same request agrees byte for byte.
		viaRef, _, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-raw", 1, stages, id, ref, false)
		if err != nil || !bytes.Equal(viaRef, digest) {
			t.Fatalf("reference form of the same request: digest equal=%v err=%v", bytes.Equal(viaRef, digest), err)
		}
	})

	t.Run("raw payload with the request event an older replica recorded", func(t *testing.T) {
		const id, identity = "bind-raw-old", "spiffe://qa.local/bind-old"
		requestJSON, err := orchestrator.KEMRewrapRequestJSONForTest(tenantA, identity, 1, stages, raw, false)
		if err != nil {
			t.Fatal(err)
		}
		legacyDigest := succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV1, requestJSON)
		legacy, err := succession.Encode(succession.KEMRewrapRequestedV1{
			TenantID: tenantA, IdentityID: identity, PredecessorEpoch: 1, RequestID: id,
			RequestDigest: legacyDigest, Stages: stages, InventorySequence: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		legacy.ID = succession.KEMRewrapRequestEventID(tenantA, id)
		if _, err := log.Append(ctx, legacy); err != nil {
			t.Fatal(err)
		}
		// The worker keeps the version 1 form: it reproduces what the older
		// replica wrote, so the immutable event is not "another request".
		digest, inventory, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, identity, 1, stages, id, raw, false)
		if err != nil || inventory != raw || !bytes.Equal(digest, legacyDigest) {
			t.Fatalf("worker on a retained version 1 request: inventory %d, digest equal=%v, err=%v", inventory, bytes.Equal(digest, legacyDigest), err)
		}
		if ev := requestEvent(id); ev.SchemaVersion != succession.KEMRewrapRequestedSchemaV1 || !bytes.Equal(ev.Data, legacy.Data) {
			t.Fatalf("the retained version 1 event changed: schema %d", ev.SchemaVersion)
		}
	})

	t.Run("no inventory stays version 1", func(t *testing.T) {
		const id = "bind-none"
		if _, inventory, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-none", 1, stages, id, 0, true); err != nil || inventory != 0 {
			t.Fatalf("empty inventory: %d, %v", inventory, err)
		}
		if ev := requestEvent(id); ev.SchemaVersion != succession.KEMRewrapRequestedSchemaV1 {
			t.Fatalf("an empty inventory wrote schema %d, want 1 (nothing to reference)", ev.SchemaVersion)
		}
	})

	t.Run("refused shapes", func(t *testing.T) {
		if _, _, err := worker.RecordKEMRewrapRequestForTest(ctx, tenantA, "spiffe://qa.local/bind-bad", 1, stages, "bind-bad-1", uint64(2*tenantview.RefBase), false); err == nil {
			t.Fatal("a value above the reference range was accepted")
		}
	})
}
