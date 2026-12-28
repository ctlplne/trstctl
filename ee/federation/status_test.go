// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

type statusCursors struct {
	CheckpointStore
	at    uint64
	moved time.Time
	holds []TenantHold
}

func (s statusCursors) FederationCheckpoint(context.Context, string) (uint64, error) {
	return s.at, nil
}
func (s statusCursors) FederationCheckpointMoved(context.Context, string) (time.Time, error) {
	return s.moved, nil
}
func (s statusCursors) FederationTenantHolds(context.Context, string) ([]TenantHold, error) {
	return s.holds, nil
}

type statusSource struct {
	peerSource
	last uint64
	err  error
}

func (s statusSource) LastSequence(context.Context) (uint64, error) { return s.last, s.err }
func (s statusSource) ReplayPassingSealed(context.Context, uint64, uint64, func(events.Event) error, func(events.SealedEvent) error) error {
	return nil
}

func TestPeerStatusSaysHowFarBehindAndWhoIsHeld(t *testing.T) {
	moved := time.Now().Add(-time.Minute)
	w := &Worker{
		checkpoints: statusCursors{at: 10, moved: moved, holds: []TenantHold{{PeerID: "west", TenantID: "tenant-b", ResumeSeq: 4, Cause: holdCauseSealed, HeldAt: moved}}},
		cfg:         Config{Peers: []Peer{{ID: "west", Region: "eu", source: statusSource{last: 17}}, {ID: "gone", source: statusSource{err: errors.New("no answer")}}}},
		stalls:      map[string]PeerStall{"gone": {PeerID: "gone", Sequence: 11, Cause: "import", Since: moved, Detail: "tenant-c secret detail"}},
	}
	got := w.PeerStatus(context.Background())
	if len(got) != 2 {
		t.Fatalf("peers = %+v", got)
	}
	west, gone := got[0], got[1]
	if !west.Reachable || west.BehindRecords != 7 || west.BehindSeconds < 59 || west.LastImportAt == nil || west.Problem != "" {
		t.Fatalf("west = %+v", west)
	}
	if len(west.Held) != 1 || west.Held[0].TenantID != "tenant-b" || west.Held[0].FromRecord != 4 || !strings.Contains(west.Held[0].Reason, "sealed") {
		t.Fatalf("held = %+v", west.Held)
	}
	if gone.Reachable || !strings.Contains(gone.Problem, "Record 11") || strings.Contains(gone.Problem, "tenant-c") || gone.ProblemSince == nil {
		t.Fatalf("gone = %+v", gone)
	}
}
