// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0287ConsumerLabelHeldByOtherSubject proves a label first reported by one
// subject is not reusable by another reader.
func TestC0287ConsumerLabelHeldByOtherSubject(t *testing.T) {
	rows := []store.SecretDelivery{{Consumer: "billing", ReportedBy: "svc-billing"}, {Consumer: "web", ReportedBy: "svc-web"}}
	if !consumerLabelHeldByOther(rows, "billing", "intruder") {
		t.Fatal("another subject may report under billing's label")
	}
	if consumerLabelHeldByOther(rows, "billing", "svc-billing") {
		t.Fatal("the original reporter is refused")
	}
	if consumerLabelHeldByOther(rows, "new-consumer", "intruder") {
		t.Fatal("an unused label is refused")
	}
}
