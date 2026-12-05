// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agentid/taskenv"
)

// TestC0056BrokerTaskEnvelopeTrustIsPerTenant proves a requester key placed for
// one tenant does not authorize an envelope bound in another.
func TestC0056BrokerTaskEnvelopeTrustIsPerTenant(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	now := time.Now().UTC()
	env, publicDER := signedEnvelopeFor(t, "req-key-1", taskenv.Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(time.Hour).Unix()}, &taskenv.Audience{TenantID: tenantA})
	floor := t.TempDir()
	dir := filepath.Join(floor, durableBrokerTaskRequesterDir, tenantA)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "req-key-1.der"), publicDER, 0o600); err != nil {
		t.Fatal(err)
	}
	gate := NewTenantBrokerTaskEnvelopeGate(NewDurableTaskEnvelopeTrustStore(floor).TenantTrustLookup)
	if _, err := gate(context.Background(), tenantA, encode(t, env), now); err != nil {
		t.Fatalf("the tenant the key was placed for was refused: %v", err)
	}
	if _, err := gate(context.Background(), tenantB, encode(t, env), now); !errors.Is(err, taskenv.ErrUnknownRequester) {
		t.Fatalf("another tenant's envelope bind = %v, want ErrUnknownRequester", err)
	}
}

// TestC0056BrokerTaskEnvelopeNeedsABoundedExpiry proves an envelope with no
// not_after, or one far in the future, cannot be bound.
func TestC0056BrokerTaskEnvelopeNeedsABoundedExpiry(t *testing.T) {
	now := time.Now().UTC()
	for name, window := range map[string]taskenv.Window{
		"no expiry":                          {},
		"only a not_after in a distant year": {NotAfter: now.Add(10 * 365 * 24 * time.Hour).Unix()},
		"only a not_before":                  {NotBefore: now.Add(-time.Hour).Unix()},
	} {
		env, publicDER := signedEnvelope(t, "req-key-1", window)
		gate := NewBrokerTaskEnvelopeGate(func(string) ([]byte, bool) { return publicDER, true })
		if _, err := gate(context.Background(), "tenant-a", encode(t, env), now); !errors.Is(err, ErrBrokerTaskEnvelopeExpiry) {
			t.Errorf("%s: err = %v, want ErrBrokerTaskEnvelopeExpiry", name, err)
		}
	}
}

// TestC0056BrokerTaskEnvelopeAudienceIsSignedAndTenantBound proves a signed
// envelope binds only in the tenant its requester named, even when the same
// requester key is trusted in both tenants, and that the audience is covered
// by the signature.
func TestC0056BrokerTaskEnvelopeAudienceIsSignedAndTenantBound(t *testing.T) {
	now := time.Now().UTC()
	window := taskenv.Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(time.Hour).Unix()}
	env, publicDER := signedEnvelopeFor(t, "req-key-1", window, &taskenv.Audience{TenantID: "tenant-a"})
	gate := NewBrokerTaskEnvelopeGate(func(string) ([]byte, bool) { return publicDER, true })
	if _, err := gate(context.Background(), "tenant-a", encode(t, env), now); err != nil {
		t.Fatalf("named tenant refused: %v", err)
	}
	if _, err := gate(context.Background(), "tenant-b", encode(t, env), now); !errors.Is(err, ErrBrokerTaskEnvelopeAudience) {
		t.Fatalf("bind in another tenant = %v, want ErrBrokerTaskEnvelopeAudience", err)
	}
	retargeted := env
	retargeted.Audience = &taskenv.Audience{TenantID: "tenant-b"}
	if _, err := gate(context.Background(), "tenant-b", encode(t, retargeted), now); !errors.Is(err, taskenv.ErrSignature) {
		t.Fatalf("rewritten audience = %v, want ErrSignature", err)
	}
	bare, bareDER := signedEnvelopeFor(t, "req-key-1", window, nil)
	bareGate := NewBrokerTaskEnvelopeGate(func(string) ([]byte, bool) { return bareDER, true })
	if _, err := bareGate(context.Background(), "tenant-a", encode(t, bare), now); !errors.Is(err, ErrBrokerTaskEnvelopeAudience) {
		t.Fatalf("envelope without an audience = %v, want ErrBrokerTaskEnvelopeAudience", err)
	}
	stripped := env
	stripped.Audience = nil
	withAudience, _ := env.Digest()
	withoutAudience, _ := stripped.Digest()
	if bytes.Equal(withAudience, withoutAudience) {
		t.Fatal("the audience is not part of the envelope digest")
	}
}
