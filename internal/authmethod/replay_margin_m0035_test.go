// SPDX-License-Identifier: BUSL-1.1

package authmethod

import (
	"context"
	"testing"
	"time"
)

// TestM0035ReplayRecordOutlivesTheCredential pins that the expiry handed to the
// durable single-use guard is later than the credential's own expiry by the
// margin, so a database-clock sweep cannot free a still-acceptable proof.
func TestM0035ReplayRecordOutlivesTheCredential(t *testing.T) {
	f := newOIDCFixture(t)
	guard := &memoryReplayGuard{seen: map[string]time.Time{}}
	method := f.method()
	method.Guard = guard
	exp := f.now.Add(5 * time.Minute)
	tok := f.sign(t, map[string]any{
		"iss": "https://issuer.example", "aud": "trstctl", "sub": "ci-deployer", "exp": exp.Unix(), "jti": "run-m0035",
	})
	if _, _, err := method.Authenticate(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	for _, recorded := range guard.seen {
		if got := recorded.Sub(time.Unix(exp.Unix(), 0)); got < ReplayRecordMargin {
			t.Fatalf("guard record outlives the token by %v; want at least %v", got, ReplayRecordMargin)
		}
	}
	if len(guard.seen) != 1 {
		t.Fatalf("recorded %d uses, want 1", len(guard.seen))
	}
}
