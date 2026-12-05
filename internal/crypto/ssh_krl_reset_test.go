// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
	"time"
)

// C0463: a reset is valid only for its tenant, its release list and its
// lifetime, and only under a pinned key.
func TestC0463SSHKRLResetBindsTenantReleaseAndExpiry(t *testing.T) {
	signer, pinned := tenantApproverKey(t)
	_, otherPinned := tenantApproverKey(t)
	const tenant = "11111111-1111-4111-8111-111111111111"
	release := bytes.Repeat([]byte{0xa5}, 32)
	now := time.Unix(1_800_000_000, 0)
	reset, err := SignSSHKRLReset(signer, tenant, release, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got, notAfter, err := VerifySSHKRLReset([]PublicKey{otherPinned, pinned}, tenant, reset, now)
	if err != nil || !bytes.Equal(got, release) || !notAfter.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("a valid reset was refused: release=%x notAfter=%s err=%v", got, notAfter, err)
	}
	flipped := func(at int) []byte {
		out := append([]byte(nil), reset...)
		out[at] ^= 0x01
		return out
	}
	for name, tc := range map[string]struct {
		keys   []PublicKey
		tenant string
		reset  []byte
		now    time.Time
	}{
		"no pinned key":       {nil, tenant, reset, now},
		"another key":         {[]PublicKey{otherPinned}, tenant, reset, now},
		"another tenant":      {[]PublicKey{pinned}, "22222222-2222-4222-8222-222222222222", reset, now},
		"expired":             {[]PublicKey{pinned}, tenant, reset, now.Add(24 * time.Hour)},
		"changed expiry":      {[]PublicKey{pinned}, tenant, flipped(8), now},
		"changed release":     {[]PublicKey{pinned}, tenant, flipped(20), now},
		"changed signature":   {[]PublicKey{pinned}, tenant, flipped(len(reset) - 1), now},
		"changed version":     {[]PublicKey{pinned}, tenant, flipped(0), now},
		"truncated":           {[]PublicKey{pinned}, tenant, reset[:sshKRLResetHeaderSize], now},
		"empty":               {[]PublicKey{pinned}, tenant, nil, now},
		"trailing byte flood": {[]PublicKey{pinned}, tenant, append(append([]byte(nil), reset...), make([]byte, 200)...), now},
	} {
		if _, _, err := VerifySSHKRLReset(tc.keys, tc.tenant, tc.reset, tc.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A reset may not be made to last past the maximum lifetime.
	long, err := SignSSHKRLReset(signer, tenant, release, now.Add(SSHKRLResetMaxLifetime+time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySSHKRLReset([]PublicKey{pinned}, tenant, long, now); err == nil {
		t.Error("a reset valid for longer than the maximum lifetime was accepted")
	}
	if _, err := SignSSHKRLReset(signer, tenant, release[:31], now.Add(time.Hour)); err == nil {
		t.Error("signed a reset over a short digest")
	}
	if _, err := ParseSSHKRLResetKeys(MarshalPublicKeyPEM(pinned.DER)); err != nil {
		t.Errorf("pinned key file refused: %v", err)
	}
	if _, err := ParseSSHKRLResetKeys(nil); err == nil {
		t.Error("an empty key file was accepted")
	}
}

func FuzzVerifySSHKRLReset(f *testing.F) {
	key, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		f.Fatal(err)
		return
	}
	defer key.Destroy()
	now := time.Unix(1_800_000_000, 0)
	seed, err := SignSSHKRLReset(key, "t", make([]byte, 32), now.Add(time.Hour))
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, reset []byte) {
		release, _, err := VerifySSHKRLReset([]PublicKey{key.Public()}, "t", reset, now)
		if err == nil && len(release) != 32 {
			t.Fatalf("accepted a reset with a %d-byte release digest", len(release))
		}
		_, _ = ParseSSHKRLResetKeys(reset)
	})
}
