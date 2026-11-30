// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

func TestSequentialWorkloadSourceAdmissionUsesCommittedProjection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	appendEvent := func(eventType string, payload any) (events.Event, error) {
		data, err := json.Marshal(payload)
		if err != nil {
			return events.Event{}, err
		}
		return log.Append(ctx, events.Event{Type: eventType, TenantID: h.tenant, Data: data})
	}
	trustID := uuid.NewString()
	if _, err := appendEvent(projections.EventWorkloadAttesterTrustSourceUpserted,
		projections.WorkloadAttesterTrustSourceUpserted{
			ID: trustID, Name: "workload trust", Method: "k8s_sat", Issuer: "https://issuer.example.test",
			Audience: "trstctl", JWKS: json.RawMessage(`{"keys":[]}`), Enabled: true,
		}); err != nil {
		t.Fatalf("trust source append: %v", err)
	}
	source := projections.SecretSyncWorkloadIdentitySourceUpserted{
		ID: uuid.NewString(), Name: "first", Provider: "aws",
		RoleARN:  "arn:aws:iam::123456789012:role/trstctl-secret-sync",
		Audience: "trstctl", Subject: "system:serviceaccount:default:web",
		TargetID: "aws-target", WorkloadProofRef: "secret://proof", TrustSourceID: trustID, Enabled: true,
	}
	if _, err := appendEvent(projections.EventSecretSyncWorkloadIdentityUpserted, source); err != nil {
		t.Fatalf("first source append: %v", err)
	}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source.ID = uuid.NewString()
	source.Name = "second"
	if _, err := appendEvent(projections.EventSecretSyncWorkloadIdentityUpserted, source); err == nil {
		t.Fatal("second source admission did not observe the committed target owner")
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after refused source=%d err=%v, want %d", after, err, before)
	}
	if quarantined, err := h.store.ProjectionTenantQuarantined(ctx, h.tenant); err != nil || quarantined {
		t.Fatalf("tenant service after refusal: quarantined=%t err=%v", quarantined, err)
	}
}
