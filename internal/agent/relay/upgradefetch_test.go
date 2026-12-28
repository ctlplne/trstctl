// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

// onceChannel offers its upgrade order once, to a claim that asks for it.
type onceChannel struct {
	leasedChannel
	asked   [][]string
	offered bool
	lost    atomic.Bool
}

func (c *onceChannel) ClaimJobs(_ context.Context, kinds []string, _, _ int) ([]relay.Job, error) {
	c.asked = append(c.asked, slices.Clone(kinds))
	if c.offered || !slices.Contains(kinds, relay.KindAgentUpgrade) {
		return nil, nil
	}
	c.offered = true
	return c.jobs, nil
}

func (c *onceChannel) ExtendJobClaim(ctx context.Context, id int64, attempt int) (time.Time, error) {
	if c.lost.Load() {
		return time.Time{}, relay.ErrJobClaimLost
	}
	return c.leasedChannel.ExtendJobClaim(ctx, id, attempt)
}

type beside struct {
	ch      *onceChannel
	su      *relay.SelfUpgrade
	guard   upgradeguard.Layout
	started atomic.Bool
}

// startBeside sets up an agent whose download runs beside its other jobs. The
// download is answered once release is closed.
func startBeside(t *testing.T, windows []fleet.Window, release <-chan struct{}) *beside {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(publishedBuild)
	}))
	t.Cleanup(srv.Close)
	artifact, publisherKey := signedUpgradeArtifact(t, fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH,
		URL: srv.URL, SHA256: crypto.SHA256Hex(publishedBuild)})
	b := &beside{guard: guardFolders(t), ch: &onceChannel{}}
	b.ch.jobs = []relay.Job{upgradeJob(t, fleet.UpgradeIntent{TargetVersion: "2.0.0",
		Artifacts: []fleet.Artifact{artifact}, Windows: windows})}
	ctx, cancel := context.WithCancel(context.Background())
	fetch := relay.NewUpgradeFetch(ctx)
	t.Cleanup(func() { cancel(); fetch.Wait() })
	t.Cleanup(fetch.Connect(b.ch))
	b.su = &relay.SelfUpgrade{Guard: b.guard, CurrentVersion: "1.0.0", Client: srv.Client(), Fetch: fetch,
		PublisherKeys: [][]byte{publisherKey}, WindowPoll: 5 * time.Millisecond,
		Start: func() error { b.started.Store(true); return nil }}
	return b
}

// until runs claim cycles, as the agent's timer does, until done.
func (b *beside) until(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("not reached; reports %+v", b.ch.reports)
		}
		time.Sleep(10 * time.Millisecond)
		runUpgrade(t, b.ch, b.su)
	}
}

// A download can take an hour. The cycle that claims the order returns at once,
// the agent goes on claiming its other work, and only one build is fetched.
func TestDownloadRunsBesideTheOtherJobs(t *testing.T) {
	release := make(chan struct{})
	b := startBeside(t, nil, release)
	runUpgrade(t, b.ch, b.su)
	runUpgrade(t, b.ch, b.su)
	if len(b.ch.reports) != 0 || b.started.Load() {
		t.Fatalf("handed over before the build was there: %+v", b.ch.reports)
	}
	if got := b.ch.asked[1]; slices.Contains(got, relay.KindAgentUpgrade) || !slices.Contains(got, relay.KindAgentSelfCheck) {
		t.Fatalf("during the download the agent asked for %v", got)
	}
	close(release)
	b.until(t, b.started.Load)
	if len(b.ch.reports) != 1 || b.ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports = %+v", b.ch.reports)
	}
	if got, err := os.ReadFile(b.guard.Staged()); err != nil || len(got) != len(publishedBuild) {
		t.Fatalf("staged %d bytes: %v", len(got), err)
	}
}

// A build that was fetched as the window closed waits for the next one, and is
// not installed when the control plane took the order back meanwhile.
func TestFetchedBuildWaitsForTheMaintenanceWindow(t *testing.T) {
	windows := []fleet.Window{{Days: []string{"mon"}, Start: "02:00", Minutes: 60}}
	closed := time.Date(2026, 1, 5, 4, 0, 0, 0, time.UTC) // a Monday, after the window
	release := make(chan struct{})
	close(release)
	for _, takenBack := range []bool{false, true} {
		var clock atomic.Int64
		clock.Store(closed.Unix())
		b := startBeside(t, windows, release)
		var mu sync.Mutex
		looks := 0
		b.su.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			looks++
			return time.Unix(clock.Load(), 0)
		}
		b.until(t, func() bool { mu.Lock(); defer mu.Unlock(); return looks > 5 })
		if len(b.ch.reports) != 0 || b.started.Load() {
			t.Fatalf("installed outside the window: %+v", b.ch.reports)
		}
		b.ch.lost.Store(takenBack)
		clock.Store(closed.AddDate(0, 0, 7).Add(-90 * time.Minute).Unix()) // the next window
		if takenBack {
			// The order is dropped without a word; the agent then asks for upgrades again.
			b.ch.asked = nil
			b.until(t, func() bool {
				return len(b.ch.asked) > 0 && slices.Contains(b.ch.asked[len(b.ch.asked)-1], relay.KindAgentUpgrade)
			})
			if len(b.ch.reports) != 0 || b.started.Load() {
				t.Fatalf("taken back: reports %+v, guard started %v", b.ch.reports, b.started.Load())
			}
			continue
		}
		b.until(t, b.started.Load)
		if len(b.ch.reports) != 1 || b.ch.reports[0].outcome != relay.OutcomeExecuted {
			t.Fatalf("reports %+v", b.ch.reports)
		}
	}
}
