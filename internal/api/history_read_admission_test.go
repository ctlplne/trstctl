// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"
)

func TestHistoryReadRoutesCoverReplayBackedViews(t *testing.T) {
	for _, path := range []string{
		"/api/v1/audit/events", "/api/v1/audit/export",
		"/api/v1/reports/evidence/controls", "/api/v1/mdm/intune/devices/device-1/trace",
	} {
		if !historyReadRoute(http.MethodGet, path) {
			t.Errorf("GET %s has no history admission", path)
		}
	}
	if historyReadRoute(http.MethodPost, "/api/v1/audit/events") || historyReadRoute(http.MethodGet, "/api/v1/owners") {
		t.Fatal("ordinary routes must retain their own admission")
	}
}

func TestHistoryReadSlotsReserveCapacityPerTenant(t *testing.T) {
	slots := newHistoryReadSlots(2)
	first, ok := slots.acquire("tenant-a")
	if !ok {
		t.Fatal("first tenant read was rejected")
	}
	second, ok := slots.acquire("tenant-a")
	if !ok {
		t.Fatal("second tenant read was rejected")
	}
	if _, ok := slots.acquire("tenant-a"); ok {
		t.Fatal("third tenant read exceeded its in-flight limit")
	}
	other, ok := slots.acquire("tenant-b")
	if !ok {
		t.Fatal("another tenant lost its read capacity")
	}
	first()
	reused, ok := slots.acquire("tenant-a")
	if !ok {
		t.Fatal("released tenant capacity was not reusable")
	}
	reused()
	second()
	other()
}
