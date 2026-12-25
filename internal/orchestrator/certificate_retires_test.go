// SPDX-License-Identifier: BUSL-1.1
package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func retiresStatus(t *testing.T, ctx context.Context, s *store.Store, id string) string {
	t.Helper()
	c, err := s.GetCertificate(ctx, tenantA, id)
	if err != nil {
		t.Fatal(err)
	}
	return c.Status
}

// A certificate that a host never installed ends with the next one that is signed for its
// site, and only that one: a certificate that another site holds or is installing stays
// active although the two sites share their predecessor.
func TestSuccessorRetiresOnlyTheUnusedCertificatesItNames(t *testing.T) {
	s, log, _ := recordingSpine(t)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	o := orchestrator.NewOrchestrator(log, s, nil)
	record := func(key string) store.Certificate {
		t.Helper()
		c, _ := recordingCertificates(t)
		c.IssuanceIdempotencyKey = key
		got, err := o.RecordCertificate(ctx, tenantA, c)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	shared := record("issue:transition:retires-shared")
	unused := record("agentcsr:41:2:0123456789abcdef")
	otherSite := record("agentcsr:57:2:0123456789abcdef")
	revoked := record("agentcsr:42:2:0123456789abcdef")
	if err := o.RevokeCertificate(ctx, tenantA, revoked.Fingerprint, revoked.Serial, "keyCompromise", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	next, _ := recordingCertificates(t)
	next.IssuanceIdempotencyKey = "agentcsr:60:2:0123456789abcdef"
	next.RetiresIDs = []string{unused.ID, revoked.ID, "33333333-3333-4333-8333-333333333333"}
	recorded, err := o.RecordSuccessorCertificate(ctx, tenantA, next, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		shared.ID: "superseded", unused.ID: "superseded", revoked.ID: "revoked",
		otherSite.ID: "active", recorded.ID: "active",
	} {
		if got := retiresStatus(t, ctx, s, id); got != want {
			t.Fatalf("certificate %s is %s, want %s", id, got, want)
		}
	}
	if recorded.ReplacesID == nil || *recorded.ReplacesID != shared.ID {
		t.Fatal("the predecessor link changed")
	}

	// A retry of the same signing names a different list now; it records the same event
	// and retires nothing more.
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	retry := next
	retry.RetiresIDs = []string{otherSite.ID}
	if _, err := o.RecordSuccessorCertificate(ctx, tenantA, retry, shared.ID); err != nil {
		t.Fatalf("a retry with another list is not idempotent: %v", err)
	}
	if after, err := log.LastSequence(ctx); err != nil || after != head {
		t.Fatalf("the retry appended an event: %d %v", after, err)
	}
	if got := retiresStatus(t, ctx, s, otherSite.ID); got != "active" {
		t.Fatalf("the retry retired a certificate of another site: %s", got)
	}
	event, found, err := log.EventAtSequence(ctx, head)
	if err != nil || !found {
		t.Fatal(err)
	}
	var payload projections.CertificateRecorded
	if err := json.Unmarshal(event.Data, &payload); err != nil || len(payload.RetiresIDs) != 3 {
		t.Fatalf("the event does not carry the list: %v %v", payload.RetiresIDs, err)
	}
	if bytes.Contains(event.Data, []byte(otherSite.ID)) {
		t.Fatal("the event names a certificate that was not retired")
	}
}
