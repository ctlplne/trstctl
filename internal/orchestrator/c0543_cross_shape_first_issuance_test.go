// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// An older replica retained a first-issuance retry grant naming the raw row
// ID. A repeat of the same grant request meets that event: the writer returns
// the retained grant, appends no second event and never re-qualifies.
func TestC0543FirstIssuanceRetryWriterConvergesOnARetainedOldShapeGrant(t *testing.T) {
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	identityID, requestKey, retryKey, reason := uuid.NewString(), "c0543-first-request", "c0543-retry-key", "dependency restored"
	actor, _ := events.ActorFromContext(ctx)
	identity, err := json.Marshal([]any{"first-issuance-retry-v1", tenantA, retryKey, actor})
	if err != nil {
		t.Fatal(err)
	}
	eventID := "issuance-retry:" + crypto.SHA256Hex(identity)
	old, err := json.Marshal(store.FirstIssuanceRetryReceipt{
		EventID: eventID, IdentityID: identityID, RequestKey: requestKey, OutboxRef: 4242, // a raw row ID
		OriginalPayloadSHA256: crypto.SHA256Hex([]byte("original")), Attempts: 1,
		ProofKind: "recorded_certificate", Reason: reason, RequestedAt: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{ID: eventID, TenantID: tenantA, Type: projections.EventFirstIssuanceRetryRequested,
		SchemaVersion: 1, Data: old}); err != nil {
		t.Fatalf("seed the retained old-shape grant: %v", err)
	}
	qualify := func(context.Context, store.FirstIssuanceRetryCommand) (string, error) {
		return "", errors.New("a retained grant must not be qualified again")
	}
	got, err := orch.RequestFirstIssuanceRetry(ctx, tenantA, identityID, requestKey, retryKey, reason, qualify)
	if err != nil {
		t.Fatalf("repeat over a retained old-shape grant: %v", err)
	}
	if got.EventID != eventID || got.OutboxRef != 4242 {
		t.Fatalf("returned grant = %+v, want the retained one", got)
	}
	if n, versions := countEvents(t, log, projections.EventFirstIssuanceRetryRequested); n != 1 || versions[0] != 1 {
		t.Fatalf("grants = %d at versions %v, want only the retained old-shape event", n, versions)
	}
	if err := projections.New(st).Rebuild(ctx, log); err != nil {
		t.Fatalf("cold replay of the old-shape grant: %v", err)
	}
}
