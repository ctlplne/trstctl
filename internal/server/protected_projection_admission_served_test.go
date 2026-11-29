// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

func TestProtectedCoreAdmissionValidatesProjectionBeforePublication(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	jobID := uuid.NewString()
	epoch, err := h.store.ApplicationSecretTenantEpoch(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealTenantValue(ctx, h.srv.tenantCrypto, h.srv.kek, h.tenant,
		[]byte("fixture-value"), secretSyncAAD(h.tenant, "fixture-target", jobID, "VALUE"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(projections.SecretSyncQueued{
		TenantEpoch: epoch, ID: jobID, SecretName: "fixture/source", SecretVersion: 1,
		Target: "fixture-target", RemoteKey: "VALUE", ValueDigest: crypto.SHA256Hex([]byte("fixture-value")),
		IdempotencyKey: "fixture-command", Sealed: sealed,
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := h.log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.log.Append(ctx, events.Event{
		ID: uuid.NewString(), Type: projections.EventSecretSyncQueued,
		TenantID: h.tenant, SchemaVersion: projections.SecretSyncEventSchemaVersion, Data: payload,
	}); err == nil || !strings.Contains(err.Error(), "identity is not canonical") {
		t.Fatalf("protected core projection validation = %v, want canonical identity refusal", err)
	}
	if after, err := h.log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after rejected protected event = %d, err=%v, want %d", after, err, before)
	}
}
