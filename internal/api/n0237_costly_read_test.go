// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestN0237CostlyReadIsBoundedPerTenant proves one tenant runs at most
// costlyReadSlots whole-inventory reads of a kind at once, each under a
// deadline: a further request waits, then is refused with 429, while another
// tenant and the same tenant after a release are admitted (also N0224, N0112).
func TestN0237CostlyReadIsBoundedPerTenant(t *testing.T) {
	old := costlyReadWait
	costlyReadWait = 150 * time.Millisecond
	t.Cleanup(func() { costlyReadWait = old })
	a := &API{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/contextual-priorities", nil)
	var held []func()
	for i := 0; i < costlyReadSlots; i++ {
		admitted, done, ok := a.admitCostlyRead(httptest.NewRecorder(), req, "risk-contextual", "t1")
		if !ok {
			t.Fatalf("read %d refused", i+1)
		}
		if dl, has := admitted.Context().Deadline(); !has || time.Until(dl) > costlyReadTimeout {
			t.Fatal("no request deadline")
		}
		held = append(held, done)
	}
	rec := httptest.NewRecorder()
	if _, _, ok := a.admitCostlyRead(rec, req, "risk-contextual", "t1"); ok || rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("read past the limit: ok=%v status=%d", ok, rec.Code)
	}
	if _, d, ok := a.admitCostlyRead(httptest.NewRecorder(), req, "risk-contextual", "t2"); !ok {
		t.Fatal("another tenant was refused")
	} else {
		d()
	}
	// A waiting request is admitted as soon as a slot frees.
	go func() {
		time.Sleep(30 * time.Millisecond)
		held[0]()
	}()
	if _, d, ok := a.admitCostlyRead(httptest.NewRecorder(), req, "risk-contextual", "t1"); !ok {
		t.Fatal("a waiting request was not admitted after a release")
	} else {
		d()
	}
	held[1]()
	if len(a.costlyReadActive) != 0 {
		t.Fatalf("counters left behind: %v", a.costlyReadActive)
	}
}
