// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// Before the first install a listener usually serves a placeholder for another
// name. The dry run reports that and still passes: the deploy's own proof
// checks verify_server_name against the new certificate. A matching
// certificate reads as before.
func TestHostDryRunAcceptsAPlaceholderForAnotherName(t *testing.T) {
	placeholder, err := tlsprobe.NewServingTestServer("placeholder.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(placeholder.Close)
	got := probeHostListener(t.Context(), placeholder.Addr, "shop.trial.test", nil)
	if got.Status != StepOK || !strings.Contains(got.Detail, "not yet valid for verify_server_name shop.trial.test") ||
		!strings.Contains(got.Detail, "requires a certificate valid for shop.trial.test") {
		t.Fatalf("placeholder listener = %+v; want ok with the name explained", got)
	}
	matching, err := tlsprobe.NewServingTestServer("shop.trial.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(matching.Close)
	if got := probeHostListener(t.Context(), matching.Addr, "shop.trial.test", nil); got.Status != StepOK || strings.Contains(got.Detail, "not yet valid") {
		t.Fatalf("matching listener = %+v", got)
	}
}
