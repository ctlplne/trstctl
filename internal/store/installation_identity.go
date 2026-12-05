// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// C0432 (owner decision 2026-12-05): the installation's identity for offline
// licensing. The ID is minted once, at the first start, and kept in the
// database; the clock floor is the latest time this installation has recorded
// seeing.

// InstallationIdentity is the one deployment-wide identity row.
type InstallationIdentity struct {
	InstallID  string
	CreatedAt  time.Time
	ClockFloor time.Time
}

// EnsureInstallationIdentity returns the installation's identity, recording
// candidate as its ID when none exists yet. Replicas starting together agree:
// the first insert wins and the others read it back.
func (s *Store) EnsureInstallationIdentity(ctx context.Context, candidate string, now time.Time) (InstallationIdentity, error) {
	if candidate == "" {
		return InstallationIdentity{}, errors.New("store: an installation id candidate is required")
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO public.installation_identity (singleton, install_id, created_at, clock_floor)
		 VALUES (true, $1, $2, $2) ON CONFLICT (singleton) DO NOTHING`, candidate, now.UTC()); err != nil {
		return InstallationIdentity{}, fmt.Errorf("store: record the installation id: %w", err)
	}
	return s.InstallationIdentity(ctx)
}

// InstallationIdentity reads the installation's identity.
func (s *Store) InstallationIdentity(ctx context.Context) (InstallationIdentity, error) {
	var out InstallationIdentity
	err := s.pool.QueryRow(ctx,
		`SELECT install_id, created_at, clock_floor FROM public.installation_identity WHERE singleton`).
		Scan(&out.InstallID, &out.CreatedAt, &out.ClockFloor)
	if err != nil {
		return InstallationIdentity{}, fmt.Errorf("store: read the installation identity: %w", err)
	}
	return out, nil
}

// AdvanceInstallationClockFloor raises the recorded clock floor to now when
// now is later, and returns the floor that stands. It never lowers it.
func (s *Store) AdvanceInstallationClockFloor(ctx context.Context, now time.Time) (time.Time, error) {
	var floor time.Time
	err := s.pool.QueryRow(ctx,
		`UPDATE public.installation_identity SET clock_floor = GREATEST(clock_floor, $1)
		  WHERE singleton RETURNING clock_floor`, now.UTC()).Scan(&floor)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: advance the installation clock floor: %w", err)
	}
	return floor, nil
}
