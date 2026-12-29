// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

// A certificate in service is renewed although nobody confirmed its owner record in time: a
// missed reminder must not become an outage. The event says that the confirmation was missing, a
// new certificate still waits for it, and a restore reads the history the same whatever the
// cadence is set to later.
func TestServedRenewalGoesOnWhenNobodyConfirmsTheOwner(t *testing.T) {
	cadence := 5 * time.Second
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"example.test"}}
		d.OwnershipAttestationCadence = cadence
	})
	ctx := context.Background()
	token := seedScopedTokenSubject(t, h.store, h.tenant, "ownership-admin@example.test",
		"owners:read", "owners:write", "identities:read", "identities:write", "certs:issue")
	ownerID := servedCreateID(t, h, token, "lapse-owner", "/api/v1/owners", map[string]any{
		"kind": "service", "name": "payments production", "email": "payments@example.test",
		"application_id": "APP-1", "environment": "production",
	})
	inService := aud44CreateIssuedIdentity(t, h, token, ownerID, "lapse-in-service")
	excepted := aud44CreateIssuedIdentity(t, h, token, ownerID, "lapse-excepted")
	waiting := aud44CreateIssuedIdentity(t, h, token, ownerID, "lapse-new")
	aud44GrantException(t, h, token, excepted, "owner is on leave", time.Now().Add(time.Hour), "lapse-exception")

	deployed := false
	for attempt := range 20 { // a busy machine can take longer than the cadence
		n := string(rune('a' + attempt))
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners/"+ownerID+"/attest", token, "lapse-attest-"+n, map[string]any{})
		if status != http.StatusOK {
			t.Fatalf("confirm the owner = %d: %s", status, body)
		}
		if status, _ = aud44Transition(t, h, token, inService, "lapse-deploy-"+n, "deployed"); status == http.StatusOK {
			deployed = true
			break
		}
	}
	if !deployed {
		t.Fatal("the certificate was never deployed within the cadence")
	}
	time.Sleep(cadence + 100*time.Millisecond)

	if status, body := aud44Transition(t, h, token, waiting, "lapse-deploy-new", "deployed"); status != http.StatusConflict || !strings.Contains(string(body), "stale") {
		t.Fatalf("first deployment without a current confirmation = %d: %s, want 409", status, body)
	}
	if status, body := aud44Transition(t, h, token, excepted, "lapse-deploy-excepted", "deployed"); status != http.StatusOK {
		t.Fatalf("deployment under an exception = %d: %s", status, body)
	}
	if status, body := aud44Transition(t, h, token, inService, "lapse-renew", "renewing"); status != http.StatusOK {
		t.Fatalf("start of a renewal without a current confirmation = %d: %s", status, body)
	}
	if status, body := aud44Transition(t, h, token, inService, "lapse-renewed", "deployed"); status != http.StatusOK {
		t.Fatalf("end of a renewal without a current confirmation = %d: %s", status, body)
	}

	var renewed *store.OwnershipReadinessEvidence
	if err := h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type != projections.EventIdentityRenewed {
			return nil
		}
		var body struct {
			OwnershipReadiness *store.OwnershipReadinessEvidence `json:"ownership_readiness"`
		}
		renewed = nil
		err := json.Unmarshal(e.Data, &body)
		renewed = body.OwnershipReadiness
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if renewed == nil || renewed.Mode != store.OwnershipReadinessLapsed || renewed.LapseReason != "ownership_attestation_is_missing_or_stale" ||
		renewed.AttestedBy != "ownership-admin@example.test" || renewed.AttestationDueAt == nil || !renewed.AttestationDueAt.Before(renewed.EvaluatedAt) {
		t.Fatalf("the renewal does not say that the confirmation was missing: %+v", renewed)
	}

	for _, later := range []string{"1h", "8760h"} {
		t.Run("restored with a cadence of "+later, func(t *testing.T) {
			cfg := config.Default()
			cfg.Lifecycle.OwnershipAttestationCadence = later
			target := newServerTestStore(t)
			if err := rebuildRestoredReadModel(ctx, cfg, target, h.log, testAuditSigningKey(t), "cold recovery", nil); err != nil {
				t.Fatalf("the history does not restore: %v", err)
			}
			identity, err := target.GetIdentity(ctx, h.tenant, inService)
			if err != nil || identity.Status != "deployed" {
				t.Fatalf("restored identity = %+v, %v", identity, err)
			}
		})
	}
}
