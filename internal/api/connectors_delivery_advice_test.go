// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/store"
)

// A delivery that the host refused says what to change and how to try again.
func TestRefusedDeliveryDetailSaysWhatToChange(t *testing.T) {
	// The history puts the host's phrase at the end of its own sentence.
	recorded := "attempt failed on enrolled agent web-1; delivery is not confirmed: " + transport.RenewInstallRefusedWrite
	got := toConnectorDeliveryResponse(store.ConnectorDeliveryReceipt{Detail: recorded}).Detail
	if !strings.Contains(got, "allowed_roots") || !strings.Contains(got, "retry the renewal") || !strings.HasPrefix(got, recorded) {
		t.Fatalf("detail %q lacks what to change", got)
	}
	if got := toConnectorDeliveryResponse(store.ConnectorDeliveryReceipt{Detail: "queued"}).Detail; got != "queued" {
		t.Fatalf("an ordinary detail changed to %q", got)
	}
}
