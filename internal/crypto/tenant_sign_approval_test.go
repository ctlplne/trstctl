// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

func tenantApproverKey(t *testing.T) (*LockedSigner, PublicKey) {
	t.Helper()
	key, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key, key.Public()
}

// A tenant sign approval is a signature only the tenant's approver key can
// make. It authorizes one signing tuple for one tenant until it expires, and
// the party that checks it holds nothing that could mint another.
func TestTenantSignApprovalBindsTenantIntentAndExpiry(t *testing.T) {
	approver, pinned := tenantApproverKey(t)
	other, otherPinned := tenantApproverKey(t)
	const tenant = "11111111-1111-4111-8111-111111111111"
	intent := SignIntent{KeyHandle: "tenant-ca-1", Purpose: 2, Hash: SHA256, Digest: []byte("0123456789abcdef0123456789abcdef")}
	now := time.Unix(1_800_000_000, 0)
	approval, err := SignTenantSignApproval(approver, tenant, intent, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	nonce, notAfter, err := VerifyTenantSignApproval([]PublicKey{otherPinned, pinned}, tenant, intent, approval, now)
	if err != nil || len(nonce) != 16 || !notAfter.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("a valid approval was refused: nonce=%x notAfter=%s err=%v", nonce, notAfter, err)
	}
	second, err := SignTenantSignApproval(approver, tenant, intent, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	secondNonce, _, err := VerifyTenantSignApproval([]PublicKey{pinned}, tenant, intent, second, now)
	if err != nil || string(secondNonce) == string(nonce) {
		t.Fatalf("two approvals share a nonce or the second is refused: %v", err)
	}

	changed := func(mutate func(*SignIntent)) SignIntent {
		copy := intent
		copy.Digest = append([]byte(nil), intent.Digest...)
		mutate(&copy)
		return copy
	}
	flipped := func(at int) []byte {
		out := append([]byte(nil), approval...)
		out[at] ^= 0x01
		return out
	}
	for name, tc := range map[string]struct {
		keys     []PublicKey
		tenant   string
		intent   SignIntent
		approval []byte
		now      time.Time
	}{
		"another tenant":       {[]PublicKey{pinned}, "22222222-2222-4222-8222-222222222222", intent, approval, now},
		"another digest":       {[]PublicKey{pinned}, tenant, changed(func(i *SignIntent) { i.Digest[0] ^= 1 }), approval, now},
		"another key handle":   {[]PublicKey{pinned}, tenant, changed(func(i *SignIntent) { i.KeyHandle = "tenant-ca-2" }), approval, now},
		"another purpose":      {[]PublicKey{pinned}, tenant, changed(func(i *SignIntent) { i.Purpose = 3 }), approval, now},
		"another hash":         {[]PublicKey{pinned}, tenant, changed(func(i *SignIntent) { i.Hash = SHA384 }), approval, now},
		"an unpinned approver": {[]PublicKey{otherPinned}, tenant, intent, approval, now},
		"no pinned approver":   {nil, tenant, intent, approval, now},
		"expired":              {[]PublicKey{pinned}, tenant, intent, approval, now.Add(2 * time.Minute)},
		"valid for too long":   {[]PublicKey{pinned}, tenant, intent, approval, now.Add(-TenantSignApprovalMaxLifetime)},
		"a changed expiry":     {[]PublicKey{pinned}, tenant, intent, flipped(8), now},
		"a changed nonce":      {[]PublicKey{pinned}, tenant, intent, flipped(12), now},
		"a changed signature":  {[]PublicKey{pinned}, tenant, intent, flipped(len(approval) - 3), now},
		"a changed version":    {[]PublicKey{pinned}, tenant, intent, flipped(0), now},
		"truncated":            {[]PublicKey{pinned}, tenant, intent, approval[:len(approval)-1], now},
		"empty":                {[]PublicKey{pinned}, tenant, intent, nil, now},
	} {
		if _, _, err := VerifyTenantSignApproval(tc.keys, tc.tenant, tc.intent, tc.approval, tc.now); !errors.Is(err, ErrTenantSignApproval) {
			t.Errorf("%s: err = %v, want the approval refused", name, err)
		}
	}
	_ = other

	rsaKey, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer rsaKey.Destroy()
	if _, err := SignTenantSignApproval(rsaKey, tenant, intent, now.Add(time.Minute)); err == nil {
		t.Fatal("an RSA approver key was accepted")
	}
}

func TestParseTenantSignApproversAcceptsOnlyECDSAPublicKeys(t *testing.T) {
	_, first := tenantApproverKey(t)
	_, second := tenantApproverKey(t)
	block := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}) }
	keys, err := ParseTenantSignApprovers(append(block(first.DER), block(second.DER)...))
	if err != nil || len(keys) != 2 || string(keys[0].DER) != string(first.DER) || string(keys[1].DER) != string(second.DER) {
		t.Fatalf("two approver keys: %d %v", len(keys), err)
	}
	rsaKey, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer rsaKey.Destroy()
	for name, input := range map[string][]byte{
		"empty":           nil,
		"not PEM":         []byte("approver"),
		"an RSA key":      block(rsaKey.Public().DER),
		"trailing data":   append(block(first.DER), []byte("x")...),
		"a certificate":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.DER}),
		"a key then junk": append(block(first.DER), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")...),
	} {
		if _, err := ParseTenantSignApprovers(input); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzVerifyTenantSignApproval(f *testing.F) {
	key, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		f.Fatal(err)
		return
	}
	defer key.Destroy()
	intent := SignIntent{KeyHandle: "h", Purpose: 2, Hash: SHA256, Digest: make([]byte, 32)}
	now := time.Unix(1_800_000_000, 0)
	seed, err := SignTenantSignApproval(key, "t", intent, now.Add(time.Minute))
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, approval []byte) {
		_, _, _ = VerifyTenantSignApproval([]PublicKey{key.Public()}, "t", intent, approval, now)
		_, _ = ParseTenantSignApprovers(approval)
	})
}
