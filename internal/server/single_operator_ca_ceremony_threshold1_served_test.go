// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantseal"
)

// TestServedSingleOperatorCeremonyThresholdOneDoesNotStall: a lone operator's
// marked approval of a threshold-1 create_root ceremony answers promptly with
// 200. It once held the ceremony row lock while the event append's own session
// waited on it, and ended 60 s later as "datastore is busy".
func TestServedSingleOperatorCeremonyThresholdOneDoesNotStall(t *testing.T) {
	// The served binary stages every ordinary core event in the producer's
	// tenant transaction before publishing it. The default fixture log skips
	// that stage, which is why the stall never showed in a test.
	var h *servedHarness
	staged := events.WithAppendAdmission(func(ctx context.Context, e events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		if h == nil || h.store == nil {
			return publish(ctx)
		}
		return restoreEventIngressAdmissionWithCustody(h.store, func() tenantseal.Access { return publicJournalIngressAccess{} })(ctx, e, publish)
	})
	h = newServedHarnessWithEventOptions(t, config.Protocols{},
		[]events.OpenOption{events.WithRequiredPrivacyEventPolicies(), staged})
	registerServedTenant(t, h, "Operating tenant fixture")
	const soloSubject = "solo-t1@example.test"
	solo := seedServedAPIToken(t, t.Context(), h.store, h.tenant, soloSubject, []string{"*"})
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, soloSubject); err != nil {
		t.Fatalf("set single-operator mode: %v", err)
	}
	rootSpec := map[string]any{
		"common_name": "threshold one root", "max_path_len": 1,
		"ttl_seconds":         int64((365 * 24 * time.Hour).Seconds()),
		"extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, solo, "create_root", "", rootSpec, 1, "t1-ceremony")
	type result struct {
		code int
		body []byte
	}
	done := make(chan result, 1)
	go func() {
		c, b := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremony.ID+"/approvals", solo, "t1-approve",
			map[string]any{"single_operator": true})
		done <- result{c, b}
	}()
	select {
	case r := <-done:
		if r.code != http.StatusOK {
			t.Fatalf("threshold-1 single-operator approval: %d %s; want 200", r.code, r.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("threshold-1 single-operator approval did not answer within 10s (self-deadlock)")
	}

	// Creating the root appends its own event under the ceremony row lock; it
	// stalled the same way.
	created := make(chan result, 1)
	go func() {
		c, b := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", solo, "t1-root",
			map[string]any{"ceremony_id": ceremony.ID, "spec": rootSpec})
		created <- result{c, b}
	}()
	select {
	case r := <-created:
		if r.code != http.StatusCreated {
			t.Fatalf("root creation after the approval: %d %s; want 201", r.code, r.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("root creation did not answer within 10s (self-deadlock)")
	}
}
