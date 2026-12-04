// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"
)

// TestC0353ScanHookRefusalsCoalesceAndBodyKeyIgnoresDeliveryID proves refused
// deliveries add one audit record per hook and reason per window, and that a
// body-only proof keys the command by the signed body.
func TestC0353ScanHookRefusalsCoalesceAndBodyKeyIgnoresDeliveryID(t *testing.T) {
	l := &scanHookRefusalLimiter{seen: map[string]scanHookRefusalState{}}
	t0 := time.Now()
	if n, ok := l.admit("t\x00h\x00signature_missing", t0); !ok || n != 0 {
		t.Fatalf("first = %d,%v", n, ok)
	}
	for i := 0; i < 50; i++ {
		if _, ok := l.admit("t\x00h\x00signature_missing", t0.Add(time.Second)); ok {
			t.Fatal("a refusal inside the window was recorded")
		}
	}
	if _, ok := l.admit("t\x00h\x00signature_mismatch", t0.Add(time.Second)); !ok {
		t.Fatal("another reason must be recorded")
	}
	if n, ok := l.admit("t\x00h\x00signature_missing", t0.Add(2*scanHookRefusalWindow)); !ok || n != 50 {
		t.Fatalf("next window = %d,%v, want 50,true", n, ok)
	}
	body := []byte(`{"after":"abc"}`)
	first, again := secretScanHookBodyKey("github", "h1", body), secretScanHookBodyKey("github", "h1", body)
	if first != again || first == secretScanHookBodyKey("github", "h2", body) {
		t.Fatal("body key must depend on hook and body only")
	}
	if secretScanHookProofCoversDelivery("github", []byte("secret")) || !secretScanHookProofCoversDelivery("gitlab", []byte("whsec_x")) {
		t.Fatal("proof coverage mismatch")
	}
}
