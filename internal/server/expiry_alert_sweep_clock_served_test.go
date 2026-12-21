// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

// The alert sweep's time is the one every stage uses, including the expiry
// alert itself: a certificate outside the window today is alerted when the
// sweep runs at a time that puts it inside, so a time-travel test covers the
// whole pipeline, not only the stages around the alert.
func TestServedExpiryAlertUsesTheSweepClock(t *testing.T) {
	f := setupExpiryResponse(t, true)
	later := signedNotificationCertificate(t, f.h, f.ownerID, "later-"+responseName, 20*24*time.Hour)
	hasAlert := func() bool {
		rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.IdempotencyKey == "expiry:"+later.ID {
				return true
			}
		}
		return false
	}
	if _, err := f.h.srv.runLifecycleAlertsAt(t.Context(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if hasAlert() {
		t.Fatal("a certificate twenty days from expiry was alerted under a seven-day window")
	}
	if _, err := f.h.srv.runLifecycleAlertsAt(t.Context(), time.Now().UTC().Add(15*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !hasAlert() {
		t.Fatal("a sweep fifteen days later did not alert the certificate now inside its window")
	}
}
