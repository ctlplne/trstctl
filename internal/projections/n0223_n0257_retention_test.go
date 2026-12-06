// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// TestN0223SecretSyncAuthorityDropsPayloads proves the secret-sync authority
// keeps no event payload (sealed secrets) for live jobs or terminal outcomes,
// and still catches a queued command re-sent with different content.
func TestN0223SecretSyncAuthorityDropsPayloads(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111110223"
	now := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	authority := newSecretSyncLifecycleAuthority()
	mk := func(seq uint64, id, typ string, payload any) events.Event {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Sequence: seq, ID: id, Type: typ, TenantID: tenantID,
			SchemaVersion: events.DefaultSchemaVersion, Time: now, Data: data}
	}
	queued := func(seq uint64, sealed string) events.Event {
		return mk(seq, store.SecretSyncQueuedEventID(tenantID, "job-1"), EventSecretSyncQueued, SecretSyncQueued{
			ID: "job-1", SecretName: "db", SecretVersion: 1, Target: "ci", RemoteKey: "TOKEN",
			ValueDigest:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			IdempotencyKey: store.SecretSyncOutboxIdempotencyKey("ci", "job-1"), Sealed: []byte(sealed),
		})
	}
	for _, e := range []events.Event{
		mk(1, "reg", EventTenantRegistered, map[string]string{"name": "A"}),
		queued(2, "sealed-secret-bytes"),
		mk(3, store.SecretSyncDeliveredEventID(tenantID, "job-1"), EventSecretSyncDelivered, SecretSyncDelivered{ID: "job-1", Attempts: 1}),
	} {
		if _, err := authority.observe(e); err != nil {
			t.Fatal(err)
		}
	}
	job := authority.lifecycles[tenantID].jobs["job-1"]
	if job == nil || job.source.Data != nil || job.source.Sequence != 2 {
		t.Fatalf("job retained a payload or lost its sequence: %+v", job)
	}
	terminal := authority.terminalByJob[secretSyncLifecycleJobKey(tenantID, "job-1")]
	if terminal.event.Data != nil || terminal.row.PayloadDigest == "" {
		t.Fatalf("terminal retained a payload or lost its digest: %+v", terminal)
	}
	// The same queued command again is a duplicate; different content conflicts.
	if skip, err := authority.observe(queued(4, "sealed-secret-bytes")); err != nil || !skip {
		t.Fatalf("exact duplicate = (%t, %v)", skip, err)
	}
	if _, err := authority.observe(queued(5, "other-bytes")); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("conflicting queued source = %v", err)
	}
	if bytes.Contains(job.source.Data, []byte("sealed")) {
		t.Fatal("payload retained")
	}
}

// TestN0257DynamicSecretOffboardDropsSeenDigests proves an offboard releases
// the tenant's retained envelope digests, and an old event replayed after
// re-registration is still skipped, not failed.
func TestN0257DynamicSecretOffboardDropsSeenDigests(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111110257"
	now := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	authority := newDynamicSecretLifecycleAuthority()
	mk := func(seq uint64, id, typ string, payload any) events.Event {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Sequence: seq, ID: id, Type: typ, TenantID: tenantID,
			SchemaVersion: events.DefaultSchemaVersion, Time: now, Data: data}
	}
	pending := mk(2, "lease-pending", EventDynamicSecretLeasePending, DynamicSecretLeasePending{
		ID: "lease-1", IdempotencyKey: "k", Provider: "p", Role: "r",
		ExpiresAt: now.Add(time.Hour), HardExpiresAt: now.Add(2 * time.Hour),
	})
	if _, err := authority.observe(mk(1, "reg", EventTenantRegistered, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	if skip, err := authority.observe(pending); err != nil || skip {
		t.Fatalf("pending = (%t, %v)", skip, err)
	}
	if len(authority.seenByIdentity[tenantID]) != 1 {
		t.Fatalf("seen digests = %d, want 1", len(authority.seenByIdentity[tenantID]))
	}
	if _, err := authority.observe(mk(3, "off", EventTenantOffboarded, map[string]int{})); err != nil {
		t.Fatal(err)
	}
	if _, kept := authority.seenByIdentity[tenantID]; kept {
		t.Fatal("offboard kept the tenant's envelope digests")
	}
	if _, err := authority.observe(mk(4, "reg2", EventTenantRegistered, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	replay := pending
	replay.Sequence = 5
	if skip, err := authority.observe(replay); err != nil || !skip {
		t.Fatalf("old pending after re-registration = (%t, %v), want skipped", skip, err)
	}
}

// TestN0257DynamicSecretLeaseKeepsNoPayload proves a lease the classifier is
// following holds no event payload (sealed preparations and credentials), and
// that the digest it keeps decides the same things the event did: a byte-exact
// duplicate under a second random ID is skipped, a different result conflicts.
func TestN0257DynamicSecretLeaseKeepsNoPayload(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111112570"
	now := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	authority := newDynamicSecretLifecycleAuthority()
	mk := func(seq uint64, id, typ string, payload any) events.Event {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Sequence: seq, ID: id, Type: typ, TenantID: tenantID,
			SchemaVersion: events.DefaultSchemaVersion, Time: now, Data: data}
	}
	issued := func(seq uint64, id, sealed string) events.Event {
		return mk(seq, id, EventDynamicSecretLeaseIssued, DynamicSecretLeaseIssued{
			ID: "lease-1", IdempotencyKey: "k", Provider: "p", Role: "r", BackendRef: "ref-1",
			SealedCredential: []byte(sealed), ExpiresAt: now.Add(time.Hour), HardExpiresAt: now.Add(2 * time.Hour),
		})
	}
	for _, e := range []events.Event{
		mk(1, "reg", EventTenantRegistered, map[string]string{}),
		mk(2, "pending", EventDynamicSecretLeasePending, DynamicSecretLeasePending{
			ID: "lease-1", IdempotencyKey: "k", Provider: "p", Role: "r",
			ExpiresAt: now.Add(time.Hour), HardExpiresAt: now.Add(2 * time.Hour),
		}),
		issued(3, "issued-a", "sealed-credential-bytes"),
	} {
		if skip, err := authority.observe(e); err != nil || skip {
			t.Fatalf("%s = (%t, %v)", e.Type, skip, err)
		}
	}
	lease := authority.lifecycles[tenantID].leases["lease-1"]
	if lease == nil || lease.issued == nil || lease.issued.ID != "issued-a" || len(lease.issued.content) != 64 {
		t.Fatalf("lease = %+v", lease)
	}
	kept, err := json.Marshal(struct{ Source, Issued any }{
		[]string{lease.source.ID, lease.source.Type, lease.source.content},
		[]string{lease.issued.ID, lease.issued.Type, lease.issued.content, lease.issued.attempt},
	})
	if err != nil || bytes.Contains(kept, []byte("sealed-credential-bytes")) {
		t.Fatalf("the lease keeps the sealed credential: %s (%v)", kept, err)
	}
	if skip, err := authority.observe(issued(4, "issued-b", "sealed-credential-bytes")); err != nil || !skip {
		t.Fatalf("byte-exact duplicate under another ID = (%t, %v), want skipped", skip, err)
	}
	if _, err := authority.observe(issued(5, "issued-c", "another-credential")); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("a second, different issued result = %v, want a conflict", err)
	}
}
