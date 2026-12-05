// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

// These tests install lists through Apply, whose atomic update needs Unix
// file locking; on Windows Apply refuses (see install_windows_test.go).

package sshkrl

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	sshprotocol "trstctl.com/trstctl/internal/protocols/ssh"
)

const resetTestTenant = "11111111-1111-4111-8111-111111111111"

func resetKeyPair(t *testing.T) (*crypto.LockedSigner, []byte) {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key, crypto.MarshalPublicKeyPEM(key.Public().DER)
}

func signedReset(t *testing.T, key *crypto.LockedSigner, tenant string, release []byte, notAfter time.Time) Reset {
	t.Helper()
	sum, err := hex.DecodeString(crypto.SHA256Hex(release))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignSSHKRLReset(key, tenant, sum, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	return Reset{Signature: signature, Release: release}
}

// C0463: a host drops a revocation only when every dropped entry is in a
// release list that a key the host pins signed for its tenant, and the reset
// has not lapsed. Everything else leaves the installed list in place.
func TestC0463ApplyDropsRevocationsOnlyUnderAPinnedReset(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	key, pinned := resetKeyPair(t)
	otherKey, _ := resetKeyPair(t)

	// Installed: own serial 101 and an adopted list (serial 900, key ID "old").
	installed := sshprotocol.NewKRL()
	installed.RevokeSerial(101)
	installed.RevokeSerial(900)
	installed.RevokeKeyID("old")
	adopted := sshprotocol.NewKRL()
	adopted.RevokeSerial(900)
	adopted.RevokeKeyID("old")
	release := adopted.DistributeKRL(0)
	narrower := krlFixture(9, 101) // the list after the reset
	tooNarrow := krlFixture(9)     // also drops serial 101, which no reset covers

	good := signedReset(t, key, resetTestTenant, release, now.Add(time.Hour))
	for _, tc := range []struct {
		name      string
		keys      []byte
		tenant    string
		resets    []Reset
		candidate []byte
		accept    bool
	}{
		{"pinned key, covered drop", pinned, resetTestTenant, []Reset{good}, narrower, true},
		{"no reset offered", pinned, resetTestTenant, nil, narrower, false},
		{"host pins no key", nil, resetTestTenant, []Reset{good}, narrower, false},
		{"signed by a key the host does not pin", pinned, resetTestTenant, []Reset{signedReset(t, otherKey, resetTestTenant, release, now.Add(time.Hour))}, narrower, false},
		{"signed for another tenant", pinned, resetTestTenant, []Reset{signedReset(t, key, "22222222-2222-4222-8222-222222222222", release, now.Add(time.Hour))}, narrower, false},
		{"lapsed", pinned, resetTestTenant, []Reset{signedReset(t, key, resetTestTenant, release, now.Add(-time.Minute))}, narrower, false},
		{"release list swapped under the signature", pinned, resetTestTenant, []Reset{{Signature: good.Signature, Release: installed.DistributeKRL(0)}}, tooNarrow, false},
		{"drop goes beyond the release list", pinned, resetTestTenant, []Reset{good}, tooNarrow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _, _ := setupInstaller(t)
			old := installed.DistributeKRL(5)
			if err := os.WriteFile(cfg.TargetPath, old, 0o644); err != nil { // #nosec G306 -- a public KRL fixture in the test temp dir, world-readable as sshd needs (CWE-732).
				t.Fatal(err)
			}
			cfg.ResetKeysPEM, cfg.TenantID, cfg.Resets = tc.keys, tc.tenant, tc.resets
			cfg.Now = func() time.Time { return now }
			result, err := Apply(context.Background(), cfg, tc.candidate, crypto.SHA256Hex(tc.candidate))
			current, readErr := os.ReadFile(cfg.TargetPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if tc.accept {
				if err != nil || !result.ReleasedByReset || !bytes.Equal(current, tc.candidate) {
					t.Fatalf("covered reset refused: %v (released %v)", err, result.ReleasedByReset)
				}
				return
			}
			if !errors.Is(err, ErrDropsRevocations) || !bytes.Equal(current, old) {
				t.Fatalf("err = %v, want ErrDropsRevocations with the installed list kept", err)
			}
		})
	}
}

// A list that drops nothing never needs a reset and is not marked as one.
func TestC0463ApplyWithoutADropIgnoresResets(t *testing.T) {
	cfg, _, _, next := setupInstaller(t)
	_, pinned := resetKeyPair(t)
	cfg.ResetKeysPEM, cfg.TenantID = pinned, resetTestTenant
	result, err := Apply(context.Background(), cfg, next, crypto.SHA256Hex(next))
	if err != nil || result.ReleasedByReset {
		t.Fatalf("plain update: %v, released %v", err, result.ReleasedByReset)
	}
}
