// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"encoding/json"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

const (
	refTenantA = "11111111-1111-4111-8111-111111111111"
	refTenantB = "22222222-2222-4222-8222-222222222222"
)

type receiptRefFamily struct {
	eventType string
	build     func(tenant string, row int64, ref bool) any
	resolve   func(raw []byte, tenant string, version int) (int64, bool)
}

func receiptRefFamilies() []receiptRefFamily {
	jobOf := func(tn string, r int64, ref bool) int64 {
		if ref {
			return projections.EventOutboxRef(tn, r)
		}
		return r
	}
	return []receiptRefFamily{
		{EventTLSFindingCompleted,
			func(tn string, r int64, ref bool) any {
				return TLSFindingCompleted{JobRef: jobOf(tn, r, ref), Attempt: 1}
			},
			func(raw []byte, tn string, v int) (int64, bool) {
				var p TLSFindingCompleted
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			}},
		{EventTLSFindingRollbackCompleted,
			func(tn string, r int64, ref bool) any {
				return TLSFindingRollbackCompleted{RunID: "r", JobRef: jobOf(tn, r, ref), Attempt: 1}
			},
			func(raw []byte, tn string, v int) (int64, bool) {
				var p TLSFindingRollbackCompleted
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			}},
		{EventCertificateFindingApplied,
			func(tn string, r int64, ref bool) any {
				return CertificateFindingApplied{RunID: "r", JobRef: jobOf(tn, r, ref), Attempt: 1}
			},
			func(raw []byte, tn string, v int) (int64, bool) {
				var p CertificateFindingApplied
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			}},
		{EventCertificateFindingRenewed,
			func(tn string, r int64, ref bool) any {
				return CertificateFindingRenewed{RunID: "r", JobRef: jobOf(tn, r, ref), Attempt: 1}
			},
			func(raw []byte, tn string, v int) (int64, bool) {
				var p CertificateFindingRenewed
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			}},
		{EventCertificateFindingRolledBack,
			func(tn string, r int64, ref bool) any {
				return CertificateFindingRolledBack{RunID: "r", JobRef: jobOf(tn, r, ref), Attempt: 1}
			},
			func(raw []byte, tn string, v int) (int64, bool) {
				var p CertificateFindingRolledBack
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			}},
	}
}

func receiptJobField(t *testing.T, payload any) (int64, []byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	var v int64
	if err := json.Unmarshal(generic["job_id"], &v); err != nil {
		t.Fatalf("job_id: %v in %s", err, raw)
	}
	return v, raw
}

// C0543, M0067: the signed host receipts name their job by the tenant's keyed
// reference from version 2; version 1 keeps the raw row ID and still resolves.
// Wire shape, strict shape and two-tenant distance for every receipt type.
func TestC0543HostReceiptJobIsATenantReference(t *testing.T) {
	const near, far = int64(100), int64(4101)
	if len(receiptRefFamilies()) != len(newestReceiptVersion) {
		t.Fatalf("%d families under test for %d receipt types", len(receiptRefFamilies()), len(newestReceiptVersion))
	}
	for _, f := range receiptRefFamilies() {
		f := f
		t.Run(f.eventType, func(t *testing.T) {
			a1, raw1 := receiptJobField(t, f.build(refTenantA, near, true))
			a2, _ := receiptJobField(t, f.build(refTenantA, far, true))
			if a1 < tenantview.RefBase || a1 >= 1<<53 || a2 < tenantview.RefBase || a2 >= 1<<53 {
				t.Fatalf("receipts carry %d, %d: not references", a1, a2)
			}
			if d := a2 - a1; d == far-near || d == near-far {
				t.Fatalf("distance between rows is visible: %d", d)
			}
			if b, _ := receiptJobField(t, f.build(refTenantB, near, true)); b == a1 {
				t.Fatal("another tenant sees the same value")
			}
			if row, ok := f.resolve(raw1, refTenantA, ReceiptJobRefSchemaVersion); !ok || row != near {
				t.Fatalf("reference resolves to %d (%v), want %d", row, ok, near)
			}
			if row, ok := f.resolve(raw1, refTenantB, ReceiptJobRefSchemaVersion); ok && row == near {
				t.Fatal("another tenant resolves the same row")
			}
			_, rawShape := receiptJobField(t, f.build(refTenantA, near, false))
			if row, ok := f.resolve(rawShape, refTenantA, 1); !ok || row != near {
				t.Fatalf("version 1 raw ID resolves to %d (%v)", row, ok)
			}
			if _, ok := f.resolve(rawShape, refTenantA, ReceiptJobRefSchemaVersion); ok {
				t.Fatal("raw ID accepted under the reference version")
			}
			if _, ok := f.resolve(raw1, refTenantA, 1); ok {
				t.Fatal("reference accepted under version 1")
			}
			// The privacy policy for the new version is registered, like version 1's.
			if !events.HasPrivacyEventPolicy(f.eventType, ReceiptJobRefSchemaVersion) || !events.HasPrivacyEventPolicy(f.eventType, 1) {
				t.Fatal("receipt version has no privacy policy")
			}
			if events.HasPrivacyEventPolicy(f.eventType, ReceiptJobRefSchemaVersion+1) {
				t.Fatal("an unwritten version has a privacy policy")
			}
		})
	}
}

// An earlier binary decoded only version 1. A decoder that read a version 2
// receipt as a raw row ID would bind it to another tenant's job, so the decoder
// refuses a newer version rather than skipping it, and the previous table
// (version 1) refuses version 2.
func TestC0543HostReceiptDecoderRefusesNewerVersionsAndPreviousBinaryRefusesVersion2(t *testing.T) {
	previous := map[string]int{}
	for typ := range newestReceiptVersion {
		previous[typ] = 1
	}
	for _, f := range receiptRefFamilies() {
		_, raw := receiptJobField(t, f.build(refTenantA, 7, true))
		current := eventspec.Event{Type: f.eventType, TenantID: refTenantA, SchemaVersion: ReceiptJobRefSchemaVersion, Data: raw}
		if err := checkReceiptVersion(current); err != nil {
			t.Fatalf("%s v%d refused by the current decoder: %v", f.eventType, ReceiptJobRefSchemaVersion, err)
		}
		if err := checkReceiptVersionIn(current, previous); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
			t.Fatalf("%s v2 accepted by the previous table: %v", f.eventType, err)
		}
		future := current
		future.SchemaVersion = ReceiptJobRefSchemaVersion + 1
		var out map[string]any
		if err := decodeReceipt(future, &out); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
			t.Fatalf("%s v%d was read past: %v", f.eventType, future.SchemaVersion, err)
		}
	}
}
