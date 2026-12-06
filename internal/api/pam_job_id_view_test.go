// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

const pamJobTenant = "11111111-1111-1111-1111-111111111111"

func TestPAMJobIDViewNilStaysNil(t *testing.T) {
	if shownJobID(pamJobTenant, nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestPAMJobIDViewMasksCopy(t *testing.T) {
	raw := int64(42)
	got := shownJobID(pamJobTenant, &raw)
	if got == nil || *got == raw || *got <= 0 {
		t.Fatalf("masked = %v, raw = %d", got, raw)
	}
	if raw != 42 || got == &raw {
		t.Fatal("input was modified or aliased")
	}
	if back, ok := tenantview.UnmaskID(pamJobTenant, tenantview.OutboxID, *got); !ok || back != raw {
		t.Fatalf("unmask = %d, %v", back, ok)
	}
}

func TestPAMJobIDViewShapes(t *testing.T) {
	o, j := int64(7), int64(9)
	check := func(name string, outbox, receipt *int64) {
		t.Helper()
		if *outbox == 7 || *receipt == 9 {
			t.Fatalf("%s shows a raw ID", name)
		}
		if v, ok := tenantview.UnmaskID(pamJobTenant, tenantview.OutboxID, *outbox); !ok || v != 7 {
			t.Fatalf("%s outbox unmask = %d", name, v)
		}
		if v, ok := tenantview.UnmaskID(pamJobTenant, tenantview.OutboxID, *receipt); !ok || v != 9 {
			t.Fatalf("%s receipt unmask = %d", name, v)
		}
	}
	scan := store.ServiceDependentScan{OutboxID: &o, ReceiptJobID: &j}
	s := shownServiceDependentScan(pamJobTenant, scan)
	check("dependent scan", s.OutboxID, s.ReceiptJobID)
	if *scan.OutboxID != 7 || *scan.ReceiptJobID != 9 {
		t.Fatal("dependent scan input modified")
	}
	step := store.ServiceDependentStep{OutboxID: &o, ReceiptJobID: &j}
	p := shownServiceDependentStep(pamJobTenant, step)
	check("dependent step", p.OutboxID, p.ReceiptJobID)
	if *step.OutboxID != 7 || *step.ReceiptJobID != 9 {
		t.Fatal("dependent step input modified")
	}
	win := store.WindowsLocalAccountScan{OutboxID: &o, ReceiptJobID: &j}
	w := shownWindowsLocalAccountScan(pamJobTenant, win)
	check("windows scan", w.OutboxID, w.ReceiptJobID)
	if *win.OutboxID != 7 || *win.ReceiptJobID != 9 {
		t.Fatal("windows scan input modified")
	}
	if shownServiceDependentScan(pamJobTenant, store.ServiceDependentScan{}).OutboxID != nil {
		t.Fatal("empty scan gained an ID")
	}
}
