// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// openHistoryAwarePublicEventLog keeps public-event fixtures on the same
// store-backed append admission as the serving log. Its test access refuses
// protected payloads, which require a fixture with real tenant custody.
func openHistoryAwarePublicEventLog(ctx context.Context, cfg config.NATS, st *store.Store, key *jose.SigningKey) (*events.Log, error) {
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return nil, err
	}
	return openHistoryAwareEventLog(ctx, cfg, st, key,
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(st, publicJournalIngressAccess{}))
}

func TestPublicHistoryFixtureValidatesBeforeAppend(t *testing.T) {
	ctx := t.Context()
	st := newServerTestStore(t)
	tenantID := uuid.NewString()
	key, err := jose.GenerateRSASigningKey("public-history-fixture")
	if err != nil {
		t.Fatal(err)
	}
	log, err := openHistoryAwarePublicEventLog(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, st, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(ctx, events.Event{ID: "public-history-invalid", TenantID: tenantID,
		Type: projections.EventTenantRegistered, Data: []byte(`{`)}); err == nil {
		t.Fatal("malformed public event was appended")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("rejected event changed the log head: head=%d err=%v", head, err)
	}
	if _, err := log.Append(ctx, events.Event{ID: "public-history-valid", TenantID: tenantID,
		Type: projections.EventTenantRegistered, Data: []byte(`{"name":"public history fixture"}`)}); err != nil {
		t.Fatalf("validated public event: %v", err)
	}
}
