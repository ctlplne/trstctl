// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/relay"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
)

// stoppableChannel is a control plane whose rollout can be halted: it then
// extends no claim of the order and takes no report about it.
type stoppableChannel struct {
	*onceChannel
	halted, unreachable atomic.Bool
}

func (c *stoppableChannel) ExtendJobClaim(ctx context.Context, id int64, attempt int) (time.Time, error) {
	if c.halted.Load() {
		return time.Time{}, relay.ErrJobClaimLost
	}
	return c.onceChannel.ExtendJobClaim(ctx, id, attempt)
}

func (c *stoppableChannel) ReportJobResult(ctx context.Context, id int64, attempt int, outcome, detail, digest string) (bool, error) {
	if c.unreachable.Load() {
		return false, status.Error(codes.Unavailable, "no connection")
	}
	if c.halted.Load() {
		return false, nil
	}
	return c.onceChannel.ReportJobResult(ctx, id, attempt, outcome, detail, digest)
}

// fetched claims the order of an agent and lets its download end, with no claim
// cycle after it: the build waits to be handed over.
func fetched(t *testing.T, windows []fleet.Window, at time.Time) (*beside, *stoppableChannel, *atomic.Int64) {
	t.Helper()
	release := make(chan struct{})
	b := startBeside(t, windows, release)
	clock := &atomic.Int64{}
	clock.Store(at.Unix())
	b.su.Now = func() time.Time { return time.Unix(clock.Load(), 0) }
	ch := &stoppableChannel{onceChannel: b.ch}
	b.su.Fetch.Connect(ch)
	runUpgrade(t, ch, b.su)
	close(release)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		parts, _ := filepath.Glob(filepath.Join(b.guard.Inbox(), "*.part"))
		if len(parts) == 1 {
			if info, err := os.Stat(parts[0]); err == nil && info.Size() == int64(len(publishedBuild)) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the build was not fetched")
		}
	}
	time.Sleep(200 * time.Millisecond)
	return b, ch, clock
}

func handedOver(b *beside) bool {
	_, err := os.Stat(b.guard.RequestFile())
	return !errors.Is(err, os.ErrNotExist) || b.started.Load()
}

var mondayNight = []fleet.Window{{Days: []string{"mon"}, Start: "02:00", Minutes: 60}}

// mondayAt half past two is inside mondayNight.
var mondayAt = time.Date(2026, 1, 5, 2, 30, 0, 0, time.UTC)

func TestFetchedBuildOfAHaltedRolloutIsNotInstalled(t *testing.T) {
	for name, windows := range map[string][]fleet.Window{"with windows": mondayNight, "without windows": nil} {
		t.Run(name, func(t *testing.T) {
			b, ch, clock := fetched(t, windows, mondayAt)
			ch.halted.Store(true)
			clock.Store(mondayAt.Add(3 * time.Hour).Unix())
			runUpgrade(t, ch, b.su)
			clock.Store(mondayAt.Add(7 * 24 * time.Hour).Unix())
			runUpgrade(t, ch, b.su)
			if handedOver(b) {
				t.Fatal("the build of a halted rollout went to the upgrade guard")
			}
		})
	}
}

func TestFetchedBuildWaitsWhenTheWindowClosedBeforeTheHandOver(t *testing.T) {
	b, ch, clock := fetched(t, mondayNight, mondayAt)
	clock.Store(mondayAt.Add(3 * time.Hour).Unix())
	runUpgrade(t, ch, b.su)
	if handedOver(b) {
		t.Fatal("the build was handed over outside the maintenance window")
	}
	clock.Store(mondayAt.Add(7 * 24 * time.Hour).Unix())
	runUpgrade(t, ch, b.su)
	if !handedOver(b) {
		t.Fatal("the build was not handed over in the next window")
	}
}

func TestFetchedBuildIsHandedOverOnlyWhenTheReportArrived(t *testing.T) {
	b, ch, _ := fetched(t, nil, mondayAt)
	ch.unreachable.Store(true)
	runUpgrade(t, ch, b.su)
	if handedOver(b) {
		t.Fatal("the build was handed over before the control plane took the report")
	}
	ch.unreachable.Store(false)
	runUpgrade(t, ch, b.su)
	if !handedOver(b) {
		t.Fatal("the build was not handed over once the control plane answered")
	}
}
