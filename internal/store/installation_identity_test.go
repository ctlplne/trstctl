// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"
)

// C0432: the installation ID is minted once and kept, and the clock floor
// only moves forward.
func TestC0432InstallationIdentityIsMintedOnceAndTheClockFloorOnlyRises(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	// The package shares one database and the row is deployment-wide.
	if _, err := s.SystemPool().Exec(ctx, `DELETE FROM installation_identity`); err != nil {
		t.Fatal(err)
	}
	const first, second = "tci-0123456789abcdef0123456789abcdef", "tci-ffffffffffffffffffffffffffffffff"
	start := time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)

	if _, err := s.EnsureInstallationIdentity(ctx, "", start); err == nil {
		t.Fatal("an empty candidate was accepted")
	}
	if _, err := s.EnsureInstallationIdentity(ctx, "partner-lab", start); err == nil {
		t.Fatal("a typed name was stored as an installation ID")
	}
	minted, err := s.EnsureInstallationIdentity(ctx, first, start)
	if err != nil {
		t.Fatal(err)
	}
	if minted.InstallID != first || !minted.ClockFloor.Equal(start) {
		t.Fatalf("minted identity = %+v", minted)
	}
	again, err := s.EnsureInstallationIdentity(ctx, second, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if again.InstallID != first || !again.CreatedAt.Equal(minted.CreatedAt) {
		t.Fatalf("a later start replaced the installation ID: %+v", again)
	}

	later := start.Add(48 * time.Hour)
	floor, err := s.AdvanceInstallationClockFloor(ctx, later)
	if err != nil || !floor.Equal(later) {
		t.Fatalf("floor after advance = %v err=%v, want %v", floor, err, later)
	}
	// The host clock is set back: the floor stands.
	floor, err = s.AdvanceInstallationClockFloor(ctx, start)
	if err != nil || !floor.Equal(later) {
		t.Fatalf("floor after a clock rollback = %v err=%v, want it to stay at %v", floor, err, later)
	}
	read, err := s.InstallationIdentity(ctx)
	if err != nil || read.InstallID != first || !read.ClockFloor.Equal(later) {
		t.Fatalf("read back = %+v err=%v", read, err)
	}
}
