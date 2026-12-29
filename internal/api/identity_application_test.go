// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestApplicationRenewalReadbackNamesThePreviouslyObservedLeaf(t *testing.T) {
	view := identityApplicationView{Served: &applicationServed{Vantage: "connector", Fingerprint: "restored-leaf", MatchesCurrent: false}}
	got := applicationVerifyReadback(view)
	if len(got) != 1 || !strings.Contains(got[0], "restored-leaf") || !strings.Contains(got[0], "check the destination again") {
		t.Fatalf("renewal preview for a restored predecessor: %v", got)
	}
}

// A244: the inventory tells the six states apart from the identity's status
// and its delivery evidence.
func TestInventoryStateTellsTheSixStatesApartA244(t *testing.T) {
	served := store.InventoryEvidence{Fingerprint: "f", ReceiptStatus: "delivered", Active: true, ObservedVantage: "relay"}
	for _, tc := range []struct {
		status string
		e      store.InventoryEvidence
		found  bool
		want   string
	}{
		{"requested", store.InventoryEvidence{}, false, "requested"},
		{"issued", store.InventoryEvidence{}, false, "issued"},
		{"deployed", store.InventoryEvidence{Fingerprint: "f", ReceiptStatus: "delivered", Active: false}, true, "issued"},
		{"deployed", store.InventoryEvidence{Fingerprint: "f", ReceiptStatus: "delivered", Active: true}, true, "delivered"},
		{"deployed", store.InventoryEvidence{Fingerprint: "f", ReceiptStatus: "verified", Active: true}, true, "served"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "rolled_back", ReceiptReason: "rolled_back_and_reverified"}, true, "served"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "rolled_back", ReceiptReason: "rolled_back_and_reverified_chain_mismatch"}, true, "delivered"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "rolled_back", ReceiptReason: "rolled_back_to_legacy_object"}, true, "delivered"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "rolled_back"}, true, "delivered"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "delivered", ReceiptReason: "agent_delivered_verification_failed"}, true, "verify_failed"},
		{"deployed", store.InventoryEvidence{Active: true, ReceiptStatus: "verified", ProbeFailed: true}, true, "verify_failed"},
		{"issued", store.InventoryEvidence{Active: true, ReceiptStatus: "verify_failed"}, true, "verify_failed"},
		{"revoked", store.InventoryEvidence{Active: true, ReceiptStatus: "verify_failed"}, true, "revoked"},
		{"retired", store.InventoryEvidence{Active: true, ReceiptStatus: "verify_failed"}, true, "retired"},
		{"renewing", served, true, "served"},
		{"renewal_failed", served, true, "served"},
		{"revoked", served, true, "revoked"},
		{"retired", served, true, "retired"},
	} {
		if got := inventoryState(tc.status, tc.e, tc.found, ""); got != tc.want {
			t.Errorf("%s %+v: %s, want %s", tc.status, tc.e, got, tc.want)
		}
	}
	// A failed attempt speaks only for a certificate nothing has delivered yet.
	for _, tc := range []struct {
		status string
		e      store.InventoryEvidence
		found  bool
		want   string
	}{
		{"deployed", store.InventoryEvidence{}, false, "delivery_failed"},
		{"deployed", store.InventoryEvidence{ReceiptStatus: "delivered", Active: false}, true, "delivery_failed"},
		{"deployed", store.InventoryEvidence{ReceiptStatus: "delivered", Active: true}, true, "delivered"},
		{"requested", store.InventoryEvidence{}, false, "requested"},
		{"revoked", store.InventoryEvidence{}, false, "revoked"},
	} {
		if got := inventoryState(tc.status, tc.e, tc.found, store.DeliveryFailed); got != tc.want {
			t.Errorf("%s %+v after a failed delivery: %s, want %s", tc.status, tc.e, got, tc.want)
		}
	}
}
