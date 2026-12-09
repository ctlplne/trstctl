// SPDX-License-Identifier: BUSL-1.1

package revoke_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543 (M0067): the directive event the tenant reads names the determining
// watermark by the tenant's keyed reference, never by the raw stream position
// that counts every tenant's activity. The raw watermark stays where the server
// compares it: the directive row, and the signed aggregate evidence built from
// that row.
func TestC0543DirectiveEventNamesTheWatermarkByReference(t *testing.T) {
	h := newHarness(t, "c0543_directive_ref")
	ctx := t.Context()
	c := h.cascade(t)
	h.seedChainCredential(t, tenantA, "ref-chain", "ref-root", "ref-child", "ref-root", "ref-credential")
	// Another tenant's activity moves the shared counter.
	for range 3 {
		if _, err := h.log.Append(ctx, events.Event{TenantID: tenantB, Type: projections.EventTenantRegistered, Data: []byte(`{"name":"reference control tenant"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := c.EnqueueDirective(ctx, revoke.Directive{TenantID: tenantA, Subject: "ref-root", Reason: revoke.ReasonCompromise})
	if err != nil {
		t.Fatal(err)
	}
	if res.Watermark == 0 {
		t.Fatal("fixture: the watermark is the empty prefix")
	}
	stored, found, err := h.log.EventByID(ctx, res.EventID)
	if err != nil || !found {
		t.Fatalf("directive event: found=%v err=%v", found, err)
	}
	if stored.SchemaVersion != delegation.RevocationDirectiveSchemaV2 {
		t.Fatalf("directive schema version = %d, want %d", stored.SchemaVersion, delegation.RevocationDirectiveSchemaV2)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(stored.Data, &wire); err != nil {
		t.Fatal(err)
	}
	var shown uint64
	if err := json.Unmarshal(wire["watermark"], &shown); err != nil || shown == res.Watermark || !tenantview.IsRef(int64(shown)) { // #nosec G115 -- a test value far below MaxInt64 (CWE-190)
		t.Fatalf("watermark on the wire = %d (%v), want a reference that is not the raw position %d", shown, err, res.Watermark)
	}
	if bytes.Contains(stored.Data, []byte(`"watermark":`+strconv.FormatUint(res.Watermark, 10)+`,`)) ||
		bytes.Contains(stored.Data, []byte(`"watermark":`+strconv.FormatUint(res.Watermark, 10)+`}`)) {
		t.Fatalf("the raw watermark %d is in the event bytes: %s", res.Watermark, stored.Data)
	}
	if back, ok := projections.SequenceAt(tenantA, stored.Type, stored.SchemaVersion, shown); !ok || back != res.Watermark {
		t.Fatalf("reference resolves to (%d, %v), want %d", back, ok, res.Watermark)
	}
	// The row keeps the raw value: it is RLS-protected, never shown raw, and is
	// what the signed evidence and every comparison read.
	dir, found, err := h.repo.FetchRevocationDirective(ctx, tenantA, res.DirectiveID)
	if err != nil || !found || dir.Watermark != res.Watermark {
		t.Fatalf("directive row = %+v (found=%v err=%v), want raw watermark %d", dir, found, err, res.Watermark)
	}
}

// Reconcile reads either version, resolves the reference to the raw value, and
// re-derives the same descendants from it: a version 2 event heals the same
// append-to-commit gap a version 1 event always did.
func TestC0543ReconcileResolvesAReferenceWatermark(t *testing.T) {
	h := newHarness(t, "c0543_reconcile_ref")
	h.seedChainCredential(t, tenantA, "rr-chain", "rr-root", "rr-child", "rr-root", "rr-credential")
	watermark, err := h.log.CheckedHead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// A credential recorded after the directive's watermark must not be a
	// descendant of it: the fold is bounded by the RESOLVED raw value.
	directive := h.appendEvent(t, delegation.RevocationDirectiveV2{
		TenantID: tenantA, SubjectID: "rr-root", Reason: string(revoke.ReasonCompromise),
		WatermarkRef: projections.EventSequenceRef(tenantA, watermark),
	})
	h.seedChainCredential(t, tenantA, "rr-late", "rr-root", "rr-late-child", "rr-root", "rr-late-credential")
	c := h.cascade(t)
	if healed, err := c.Reconcile(t.Context(), 1); err != nil || healed != 1 {
		t.Fatalf("reconcile healed=%d err=%v", healed, err)
	}
	if !h.outboxHasKey(t, tenantA, revoke.JobIdempotencyKey(directive.ID, credID("rr-credential"))) {
		t.Fatal("reconcile did not restore the descendant at the resolved watermark")
	}
	if h.outboxHasKey(t, tenantA, revoke.JobIdempotencyKey(directive.ID, credID("rr-late-credential"))) {
		t.Fatal("reconcile folded past the resolved watermark: the reference was read as an order")
	}
	dir, found, err := h.repo.FetchRevocationDirective(t.Context(), tenantA, directive.ID)
	if err != nil || !found || dir.Watermark != watermark {
		t.Fatalf("reconciled directive row = %+v (found=%v err=%v), want raw watermark %d", dir, found, err, watermark)
	}
}

// The shape follows the version in both directions, and a version this build
// does not know stops the pass: a skipped directive is a revocation that never
// happens. That refusal is what an older replica does with a newer shape.
func TestC0543ReconcileRefusesWrongShapeAndFutureVersion(t *testing.T) {
	h := newHarness(t, "c0543_reconcile_refuse")
	h.seedChainCredential(t, tenantA, "rf-chain", "rf-root", "rf-child", "rf-root", "rf-credential")
	watermark, err := h.log.CheckedHead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ref := projections.EventSequenceRef(tenantA, watermark)
	c := h.cascade(t)

	rawUnderV2 := h.appendEvent(t, delegation.RevocationDirectiveV2{
		TenantID: tenantA, SubjectID: "rf-root", Reason: string(revoke.ReasonCompromise), WatermarkRef: watermark,
	})
	if _, err := c.Reconcile(t.Context(), rawUnderV2.Sequence); err == nil {
		t.Fatal("a raw watermark was accepted under the reference version")
	}
	refUnderV1 := h.appendEvent(t, delegation.RevocationDirectiveV1{
		TenantID: tenantA, SubjectID: "rf-root", Reason: string(revoke.ReasonCompromise), Watermark: ref,
	})
	if _, err := c.Reconcile(t.Context(), refUnderV1.Sequence); err == nil {
		t.Fatal("a reference was accepted under the raw version")
	}

	future := events.Event{
		TenantID: tenantA, Type: delegation.TypeRevocationDirective, SchemaVersion: delegation.RevocationDirectiveSchemaV2 + 1,
		Data: []byte(`{"tenant_id":"` + tenantA + `","subject_id":"rf-root","reason":"compromise","watermark":` + strconv.FormatUint(ref, 10) + `}`),
	}
	if _, err := h.log.Append(t.Context(), future); err == nil || !strings.Contains(err.Error(), "no registered privacy policy") {
		t.Fatalf("current writer accepted an unregistered directive version or returned the wrong error: %v", err)
	}

	// A newer writer could already have retained this version. Give the old
	// reader a separate real stream containing that history.
	newer, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = newer.Close() })
	if err := h.log.Replay(t.Context(), 1, func(e events.Event) error {
		_, err := newer.Append(t.Context(), e)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := newer.Append(t.Context(), future)
	if err != nil {
		t.Fatal(err)
	}
	c, err = revoke.NewCascade(newer, h.core, h.repo, h.outbox)
	if err != nil {
		t.Fatal(err)
	}
	healed, err := c.Reconcile(t.Context(), stored.Sequence)
	if !errors.Is(err, eventspec.ErrUnknownSchemaVersion) || healed != 0 {
		t.Fatalf("reconcile past a future directive version healed=%d err=%v, want ErrUnknownSchemaVersion", healed, err)
	}
}

// Two tenants' directives at the same raw position carry different references,
// neither tenant's reference leads to the position under the other's key, and
// the references show neither the order nor the distance of the positions.
func TestC0543DirectiveReferencesAcrossTenantsRevealNeitherOrderNorDistance(t *testing.T) {
	const a, b = tenantA, tenantB
	pairs := orderProbePairs()
	inversions := 0
	for _, p := range pairs {
		lo, hi := p[0], p[1]
		for _, tenant := range []string{a, b} {
			rl, rh := projections.EventSequenceRef(tenant, lo), projections.EventSequenceRef(tenant, hi)
			if rl == lo || rh == hi || rl == 0 || rh == 0 {
				t.Fatalf("%s: raw or empty references for %d and %d", tenant, lo, hi)
			}
			if d := int64(rh) - int64(rl); d == int64(hi-lo) || d == -int64(hi-lo) { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
				t.Fatalf("%s: the distance between %d and %d shows through", tenant, lo, hi)
			}
			if rh < rl {
				inversions++
			}
			if back, ok := projections.SequenceAt(tenant, delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV2, rl); !ok || back != lo {
				t.Fatalf("%s: reference does not lead back to %d (%d, %v)", tenant, lo, back, ok)
			}
		}
		ra, rb := projections.EventSequenceRef(a, lo), projections.EventSequenceRef(b, lo)
		if ra == rb {
			t.Fatalf("two tenants share a reference for position %d", lo)
		}
		if other, ok := projections.SequenceAt(b, delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV2, ra); ok && other == lo {
			t.Fatalf("tenant B resolves tenant A's reference to the same position %d", lo)
		}
	}
	if inversions == 0 {
		t.Fatal("every reference pair keeps the order of the positions: the order shows through")
	}
}

// orderProbePairs returns enough position pairs that an order-preserving
// mapping cannot pass by chance. The mask key is random per test process, so
// each pair keeps its order with probability one half; four pairs let about
// one run in 250 see no inversion at all.
func orderProbePairs() [][2]uint64 {
	pairs := [][2]uint64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	for i := uint64(0); i < 60; i++ {
		pairs = append(pairs, [2]uint64{20 + i, 1_000 + 37*i})
	}
	return pairs
}
