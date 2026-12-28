// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

// leasedChannel is a channel whose job claim can be kept alive.
type leasedChannel struct {
	fakeChannel
	mu       sync.Mutex
	extended int
}

func (c *leasedChannel) ExtendJobClaim(context.Context, int64, int) (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.extended++
	return time.Now().Add(time.Minute), nil
}

var publishedBuild = bytes.Repeat([]byte("published build "), 1<<16)

// fetchUpgrade runs one order for publishedBuild against handler and returns
// what the agent reported and left for the guard.
func fetchUpgrade(t *testing.T, handler http.HandlerFunc, prepare func(*relay.SelfUpgrade, string)) (*leasedChannel, []byte) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	guard := guardFolders(t)
	artifact, publisherKey := signedUpgradeArtifact(t, fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH,
		URL: srv.URL, SHA256: crypto.SHA256Hex(publishedBuild)})
	ch := &leasedChannel{fakeChannel: fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		TargetVersion: "2.0.0", Artifacts: []fleet.Artifact{artifact}})}}}
	su := &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", Client: srv.Client(),
		PublisherKeys: [][]byte{publisherKey}, DownloadWait: 5 * time.Millisecond}
	if prepare != nil {
		prepare(su, filepath.Join(guard.Inbox(), ".trstctl-agent-upgrade-"+artifact.SHA256+".part"))
	}
	runUpgrade(t, ch, su)
	got, _ := os.ReadFile(guard.Staged()) // #nosec G304 -- the test reads its own temp fixture (CWE-22)
	parts, err := filepath.Glob(filepath.Join(guard.Inbox(), ".trstctl-agent-upgrade-*"))
	if err != nil || len(parts) != 0 {
		t.Fatalf("unfinished downloads left behind: %v %v", parts, err)
	}
	return ch, got
}

func staged(t *testing.T, ch *leasedChannel, got []byte) {
	t.Helper()
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted || !bytes.Equal(got, publishedBuild) {
		t.Fatalf("reports %+v, staged %d bytes", ch.reports, len(got))
	}
	if ch.extended == 0 {
		t.Fatal("the job claim was not kept while the build was fetched")
	}
}

func TestSelfUpgradeWaitsItsTurnAndResumesABrokenDownload(t *testing.T) {
	var mu sync.Mutex
	var ranges []string
	ch, got := fetchUpgrade(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range"))
		try := len(ranges)
		mu.Unlock()
		switch try {
		case 1, 2:
			w.Header().Set("Retry-After", "0")
			w.WriteHeader([]int{http.StatusServiceUnavailable, http.StatusTooManyRequests}[try-1])
		case 3: // the connection breaks after a third
			w.Header().Set("Content-Length", strconv.Itoa(len(publishedBuild)))
			_, _ = w.Write(publishedBuild[:len(publishedBuild)/3])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		default:
			http.ServeContent(w, r, "build", time.Time{}, bytes.NewReader(publishedBuild))
		}
	}, nil)
	staged(t, ch, got)
	if len(ranges) != 4 || ranges[2] != "" || ranges[3] != "bytes="+strconv.Itoa(len(publishedBuild)/3)+"-" {
		t.Fatalf("ranges asked: %q", ranges)
	}
}

func TestSelfUpgradeFetchesAgainWhenTheKeptBeginningWasWrong(t *testing.T) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "build", time.Time{}, bytes.NewReader(publishedBuild))
	}
	for name, kept := range map[string][]byte{"wrong bytes": []byte("something else"), "longer than the build": append(bytes.Clone(publishedBuild), 'x')} {
		t.Run(name, func(t *testing.T) {
			ch, got := fetchUpgrade(t, serve, func(_ *relay.SelfUpgrade, part string) {
				if err := os.WriteFile(part, kept, 0o600); err != nil {
					t.Fatal(err)
				}
			})
			staged(t, ch, got)
		})
	}
}

func TestSelfUpgradeEndsAStalledConnectionAndGivesUpAtTheLimit(t *testing.T) {
	var tries int
	var mu sync.Mutex
	ch, got := fetchUpgrade(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tries++
		first := tries == 1
		mu.Unlock()
		if first {
			w.Header().Set("Content-Length", strconv.Itoa(len(publishedBuild)))
			_, _ = w.Write(publishedBuild[:100])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		http.ServeContent(w, r, "build", time.Time{}, bytes.NewReader(publishedBuild))
	}, func(su *relay.SelfUpgrade, _ string) { su.DownloadStall = 100 * time.Millisecond })
	staged(t, ch, got)

	ch, got = fetchUpgrade(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}, func(su *relay.SelfUpgrade, _ string) { su.DownloadLimit = 200 * time.Millisecond })
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed || !strings.Contains(ch.reports[0].detail, "download failed") || len(got) != 0 {
		t.Fatalf("reports %+v", ch.reports)
	}
}

func TestSelfUpgradeDoesNotAskTwiceForAMissingBuild(t *testing.T) {
	asked := 0
	ch, _ := fetchUpgrade(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.NotFound(w, r)
	}, nil)
	if asked != 1 || len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed {
		t.Fatalf("asked %d times, reports %+v", asked, ch.reports)
	}
}

func TestSelfUpgradeLeavesANewerReleaseAlone(t *testing.T) {
	guard := guardFolders(t)
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{TargetVersion: "2.0.0", PreviousVersion: "1.0.0",
		Artifacts: []fleet.Artifact{{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: "http://127.0.0.1:1/x", SHA256: strings.Repeat("a", 64)}}})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "3.0.0", PublisherKeys: [][]byte{{1}}})
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted || !strings.Contains(ch.reports[0].detail, "newer release") {
		t.Fatalf("reports %+v", ch.reports)
	}
	untouched(t, guard)
}

// An agent that was told to wait keeps its order: the wait is not counted
// against the download limit.
func TestSelfUpgradeKeepsItsOrderWhileItIsToldToWait(t *testing.T) {
	var tries atomic.Int32
	ch, got := fetchUpgrade(t, func(w http.ResponseWriter, r *http.Request) {
		if tries.Add(1) <= 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		http.ServeContent(w, r, "build", time.Time{}, bytes.NewReader(publishedBuild))
	}, func(su *relay.SelfUpgrade, _ string) { su.DownloadLimit = 500 * time.Millisecond })
	staged(t, ch, got)
}
