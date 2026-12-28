// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/api"
)

// peerStatusTimeout bounds the question to one peer: a peer that is gone must not
// hold up the page that says so.
const peerStatusTimeout = 2 * time.Second

// cursorClock is a checkpoint store that knows when a cursor last moved.
type cursorClock interface {
	FederationCheckpointMoved(ctx context.Context, peerID string) (time.Time, error)
}

var heldReasons = map[string]string{
	holdCauseSealed: "Its records are sealed with a key that only the other region holds, so they cannot be opened here.",
}

// PeerStatus implements server.FederationStatusReporter. The position and the held
// organizations come from the database, so every replica answers them; why the
// import of a whole peer stands still is known to the replica that runs it.
func (w *Worker) PeerStatus(ctx context.Context) []api.SystemRegionPeer {
	if w == nil {
		return nil
	}
	stalls := map[string]PeerStall{}
	for _, stall := range w.Stalls() {
		stalls[stall.PeerID] = stall
	}
	out := make([]api.SystemRegionPeer, 0, len(w.cfg.Peers))
	for _, peer := range w.cfg.Peers {
		status := w.peerPosition(ctx, peer)
		if stall, ok := stalls[peer.ID]; ok {
			status.Problem, status.ProblemSince = stallReason(stall), &stall.Since
		}
		out = append(out, status)
	}
	return out
}

func (w *Worker) peerPosition(ctx context.Context, peer Peer) api.SystemRegionPeer {
	ctx, cancel := context.WithTimeout(ctx, peerStatusTimeout)
	defer cancel()
	status := api.SystemRegionPeer{ID: peer.ID, Region: peer.Region, Held: []api.SystemHeldOrganization{}}
	at, err := w.checkpoints.FederationCheckpoint(ctx, peer.ID)
	if err != nil {
		return status
	}
	if clock, ok := w.checkpoints.(cursorClock); ok && at > 0 {
		if moved, err := clock.FederationCheckpointMoved(ctx, peer.ID); err == nil {
			status.LastImportAt = &moved
		}
	}
	if holds, err := w.checkpoints.FederationTenantHolds(ctx, peer.ID); err == nil {
		for _, hold := range holds {
			reason := heldReasons[hold.Cause]
			if reason == "" {
				reason = "Its records cannot be imported. The server log says why."
			}
			held := api.SystemHeldOrganization{TenantID: hold.TenantID, Reason: reason, FromRecord: hold.ResumeSeq}
			if !hold.HeldAt.IsZero() {
				held.Since = &hold.HeldAt
			}
			status.Held = append(status.Held, held)
		}
	}
	head, ok := peer.reader().(peerHead)
	if !ok {
		return status
	}
	last, err := head.LastSequence(ctx)
	if err != nil {
		return status
	}
	status.Reachable = true
	if last > at {
		status.BehindRecords = last - at
		status.BehindSeconds = int64(w.backlogAge(peer.ID, status.LastImportAt).Seconds())
	}
	return status
}

// backlogAge is for how long records have waited: as long as the running import has
// had a backlog, or, on a replica that does not run it, since the cursor last moved.
func (w *Worker) backlogAge(peerID string, moved *time.Time) time.Duration {
	w.statusMu.Lock()
	lag, known := w.behind[peerID]
	w.statusMu.Unlock()
	switch {
	case known && lag.events > 0:
		return time.Since(lag.since)
	case moved != nil:
		return time.Since(*moved)
	}
	return 0
}

// stallReason leaves out the error itself, which may name an organization.
func stallReason(stall PeerStall) string {
	if stall.Cause == holdCauseSealed {
		return fmt.Sprintf("Record %d is sealed with a key that only the other region holds, so the whole import waits there.", stall.Sequence)
	}
	return fmt.Sprintf("Record %d of the other region could not be imported, so the whole import waits there. The server log says why.", stall.Sequence)
}
