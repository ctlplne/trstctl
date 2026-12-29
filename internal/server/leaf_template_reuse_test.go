// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A retried command signs with its retained template, so that a lost reply
// yields the certificate already signed. The template also fixes the dates: a
// command first tried just before a long signer outage must not come back with a
// certificate that has expired in the meantime.
func TestLeafTemplateIsReusedOnlyWhileItsCertificateIsWorthSigning(t *testing.T) {
	const ttl = 6 * time.Minute // so a template is worth signing for 4 minutes
	start := time.Now().UTC().Truncate(time.Microsecond)
	inventory := map[string]bool{}
	command := leafCommand{tenantID: "tenant-a", key: "agentcsr:v2:1:0:abc", idem: orchestrator.NewMemoryIdempotency(),
		recorded: func(_ context.Context, serial string) (bool, error) { return inventory[serial], nil }}
	at := func(after time.Duration) (string, crypto.LeafPreparation) {
		t.Helper()
		narrowed, template, err := command.leafTemplate(t.Context(), "binding", ttl, crypto.LeafProfile{}, start.Add(after))
		if err != nil {
			t.Fatalf("template after %s: %v", after, err)
		}
		return narrowed.slot, template
	}

	firstSlot, first := at(0)
	if slot, again := at(4*time.Minute - time.Second); slot != firstSlot || again.SerialHex() != first.SerialHex() {
		t.Fatal("a retry within the reuse window changed the certificate")
	}
	// The trial's case: the first attempt failed, and the signer was reached
	// again 13 minutes later. The template dates from minute 0 and would sign a
	// certificate that expired at minute 6.
	lateSlot, late := at(13 * time.Minute)
	if lateSlot == firstSlot || late.SerialHex() == first.SerialHex() {
		t.Fatal("a late retry kept the template of an expired certificate")
	}
	if !late.ValidityAnchor.Equal(start.Add(13 * time.Minute)) {
		t.Fatalf("the late template is dated %s after the start, want 13m", late.ValidityAnchor.Sub(start))
	}
	// Minutes 12 to 16 are one window; the retry at minute 16 is in the next, but
	// the template from minute 13 is still worth signing.
	if slot, again := at(16*time.Minute + 30*time.Second); slot != lateSlot || again.SerialHex() != late.SerialHex() {
		t.Fatal("a retry changed a template that was still worth signing")
	}
	if slot, again := at(18 * time.Minute); slot == lateSlot || again.SerialHex() == late.SerialHex() {
		t.Fatal("the second template outlived its own window")
	}

	// A certificate in the inventory is the command's only one, however late the
	// retry that asks for it again.
	inventory[first.SerialHex()] = true
	if slot, again := at(24 * time.Hour); slot != firstSlot || again.SerialHex() != first.SerialHex() {
		t.Fatal("a command whose certificate is recorded was given another one")
	}

	// A profile that leaves no usable validity is refused by signing, with the
	// reason; choosing a template must not fail first.
	unusable := crypto.LeafProfile{MaxValidity: crypto.IssuanceBackdateSkew()}
	if _, _, err := (leafCommand{tenantID: "tenant-a", key: "unusable", idem: command.idem}).leafTemplate(
		t.Context(), "binding", ttl, unusable, start); err != nil {
		t.Fatalf("a profile with no usable validity: %v", err)
	}
}
