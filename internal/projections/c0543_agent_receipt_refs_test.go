// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: a host agent's signed receipt is stored in an event the tenant
// reads. The agent signs the tenant's own scrambled job number, but the event
// used to carry the raw outbox row ID beside it, which counts every tenant's
// jobs. From the reference version each receipt event names the row by the
// tenant's keyed reference; version 1 events keep the raw ID and still resolve.
type agentReceiptFamily struct {
	eventType string
	version   int
	// build returns the payload at version 1 (raw row) or the reference version.
	build func(tenant string, row int64, ref bool) any
	// resolve is the payload's own Job method run on the decoded bytes.
	resolve func(raw []byte, tenant string, version int) (int64, bool)
}

func agentReceiptFamilies() []agentReceiptFamily {
	return []agentReceiptFamily{
		{
			eventType: projections.EventWindowsLocalAccountScanObserved, version: projections.WindowsLocalAccountScanObservedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.WindowsLocalAccountScanObserved{JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.WindowsLocalAccountScanObserved
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventWindowsLocalAccountScanFailed, version: projections.WindowsLocalAccountScanFailedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.WindowsLocalAccountScanFailed{RunID: "r", JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.WindowsLocalAccountScanFailed
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventSSHTrustFleetObserved, version: projections.SSHTrustFleetObservedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.SSHTrustFleetObserved{JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.SSHTrustFleetObserved
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventEndpointRecoveryChecked, version: projections.EndpointRecoveryCheckedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.EndpointRecoveryChecked{CheckID: "c", JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.EndpointRecoveryChecked
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventEndpointRecoveryCheckFailed, version: projections.EndpointRecoveryCheckFailedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.EndpointRecoveryCheckFailed{CheckID: "c", JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.EndpointRecoveryCheckFailed
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventServiceDependentScanObserved, version: projections.ServiceDependentScanObservedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.ServiceDependentScanObserved{JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.ServiceDependentScanObserved
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventServiceDependentScanFailed, version: projections.ServiceDependentScanFailedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.ServiceDependentScanFailed{RunID: "r", JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.ServiceDependentScanFailed
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventServiceDependentStepObserved, version: projections.ServiceDependentStepObservedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.ServiceDependentStepObserved{JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.ServiceDependentStepObserved
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventWindowsLocalRotationObserved, version: projections.WindowsLocalRotationObservedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.WindowsLocalRotationObserved{JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.WindowsLocalRotationObserved
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
		{
			eventType: projections.EventCertificateCustodyAttested, version: projections.CertificateCustodyAttestedRefSchemaVersion,
			build: func(tn string, r int64, ref bool) any {
				if ref {
					r = projections.EventOutboxRef(tn, r)
				}
				return projections.CertificateCustodyAttested{Fingerprint: "f", JobRef: r, Attempt: 1}
			},
			resolve: func(raw []byte, tn string, v int) (int64, bool) {
				var p projections.CertificateCustodyAttested
				if json.Unmarshal(raw, &p) != nil {
					return 0, false
				}
				return p.Job(tn, v)
			},
		},
	}
}

func jobIDField(t *testing.T, payload any) (int64, []byte) {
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

// The wire shape: the job_id field of a new receipt is a reference, hides how far
// apart two rows are, differs between tenants, and resolves to its row; the raw
// shape is refused under the reference version and the reference under version 1.
func TestC0543AgentReceiptJobIDIsATenantReference(t *testing.T) {
	const near, far = int64(100), int64(4101) // another tenant queued 4000 jobs between
	for _, f := range agentReceiptFamilies() {
		f := f
		t.Run(f.eventType, func(t *testing.T) {
			a1, raw1 := jobIDField(t, f.build(tenantA, near, true))
			a2, raw2 := jobIDField(t, f.build(tenantA, far, true))
			if a1 < tenantview.RefBase || a1 >= 1<<53 || a2 < tenantview.RefBase || a2 >= 1<<53 {
				t.Fatalf("receipts carry %d, %d: not references", a1, a2)
			}
			if d := a2 - a1; d == far-near || d == near-far {
				t.Fatalf("distance between rows is visible: %d", d)
			}
			if b, _ := jobIDField(t, f.build(tenantB, near, true)); b == a1 {
				t.Fatalf("another tenant sees the same value %d", b)
			}
			if row, ok := f.resolve(raw1, tenantA, f.version); !ok || row != near {
				t.Fatalf("reference resolves to %d (%v), want %d", row, ok, near)
			}
			if row, ok := f.resolve(raw2, tenantA, f.version); !ok || row != far {
				t.Fatalf("reference resolves to %d (%v), want %d", row, ok, far)
			}
			if _, ok := f.resolve(raw1, tenantB, f.version); ok {
				// Another tenant's key yields a different row or none; never this row.
				if row, _ := f.resolve(raw1, tenantB, f.version); row == near {
					t.Fatal("another tenant resolves the same row from the reference")
				}
			}
			// Strict shape: a version-1 event holds a raw ID, the reference version a reference.
			_, rawShape := jobIDField(t, f.build(tenantA, near, false))
			if row, ok := f.resolve(rawShape, tenantA, 1); !ok || row != near {
				t.Fatalf("version 1 raw ID resolves to %d (%v)", row, ok)
			}
			if _, ok := f.resolve(rawShape, tenantA, f.version); ok {
				t.Fatal("raw ID accepted under the reference version")
			}
			if _, ok := f.resolve(raw1, tenantA, 1); ok {
				t.Fatal("reference accepted under version 1")
			}
			if v, ok := projections.OutboxRefVersionOf(f.eventType); !ok || v != f.version {
				t.Fatalf("outbox reference version = %d (%v), want %d", v, ok, f.version)
			}
		})
	}
}
