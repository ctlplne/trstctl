// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

type pqcIngressDomainStore struct{}

func (pqcIngressDomainStore) WithTenantKeyDomainShared(_ context.Context, _ string, fn func(*store.TenantKeyDomain) error) error {
	return fn(nil)
}

func TestPQCPostureReceiptsAuthenticateSealedTenantIntent(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	const runID, assetID, revision = "run-posture-ingress", "asset-posture-ingress", "revision-posture-ingress"
	key, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x72}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	access, err := tenantseal.NewAccess(pqcIngressDomainStore{}, key, registry)
	if err != nil {
		t.Fatal(err)
	}
	makePayload := func(destination, requestKey string) []byte {
		t.Helper()
		aad := []byte(strings.Join([]string{"pqc-tls-posture-outbox-v1", tenantID,
			destination, requestKey, runID, assetID, revision}, "\x00"))
		var sealed []byte
		if err := access.WithTenant(t.Context(), tenantID, func(cipher tenantseal.Cipher) error {
			var sealErr error
			sealed, sealErr = cipher.Seal([]byte("bounded posture command"), aad)
			return sealErr
		}); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{"format": "trstctl.pqc-tls-posture.sealed",
			"version": 1, "run_id": runID, "asset_id": assetID,
			"target_revision": revision, "sealed": sealed})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	makeEvent := func(kind string, version int, value any) events.Event {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Type: kind, TenantID: tenantID, SchemaVersion: version, Data: body}
	}
	completed := makeEvent("licensed_crypto.migration.tls_finding_completed", events.DefaultSchemaVersion, map[string]any{
		"intent": projections.LicensedCryptoMigrationTLSPosture{
			RunID: runID, AssetID: assetID, TargetRevision: revision,
			RequiredAgentID:     "agent-posture-ingress",
			SealedOutboxPayload: makePayload("pqc.posture", "licensed-crypto-migration-tls:"+runID+":"+assetID),
		}, "receipt": map[string]any{},
	})
	rollbackKey := "licensed-crypto-migration-tls-rollback:" + runID + ":target-posture-ingress"
	rollback := makeEvent("licensed_crypto.migration.tls_posture.rollback_requested", 3, map[string]any{
		"run_id": runID, "intents": []map[string]any{{"target_id": "target-posture-ingress",
			"asset_ids": []string{assetID}, "idempotency_key": rollbackKey,
			"required_agent_id": "agent-posture-ingress", "required_agent_role": "network",
			"payload": json.RawMessage(makePayload("pqc.posture.rollback", rollbackKey))}},
	})
	for _, candidate := range []events.Event{completed, rollback} {
		if !events.SealedBearingEvent(candidate) {
			t.Errorf("%s was not identified as sealed-bearing", candidate.Type)
		}
		if err := validateSealedIngressCandidate(t.Context(), access, candidate); err != nil {
			t.Errorf("current tenant %s refused: %v", candidate.Type, err)
		}
		wrongTenant := candidate
		wrongTenant.TenantID = "22222222-2222-4222-8222-222222222222"
		if err := validateSealedIngressCandidate(t.Context(), access, wrongTenant); err == nil {
			t.Errorf("another tenant accepted %s", candidate.Type)
		}
	}
	changedCompletion := completed
	changedCompletion.Data = bytes.Replace(completed.Data, []byte(assetID), []byte("different-asset"), 1)
	if err := validateSealedIngressCandidate(t.Context(), access, changedCompletion); err == nil {
		t.Fatal("changed completion identity accepted the sealed intent")
	}
	changedRollback := rollback
	changedRollback.Data = bytes.Replace(rollback.Data,
		[]byte(`"target_id":"target-posture-ingress"`), []byte(`"target_id":"different-target"`), 1)
	if bytes.Equal(changedRollback.Data, rollback.Data) {
		t.Fatal("rollback target fixture did not change")
	}
	if err := validateSealedIngressCandidate(t.Context(), access, changedRollback); err == nil {
		t.Fatal("changed rollback identity accepted the sealed intent")
	}
}
