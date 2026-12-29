// SPDX-License-Identifier: BUSL-1.1

package server

// A fleet behind one address fetches its build with the agent's own download
// code, through the places that the control plane gives one address. The default
// run is small. For the fleet of the acceptance criterion:
//
//	TRSTCTL_FLEET_SIM_AGENTS=1000 go test ./internal/server -run TestAFleetBehindOneAddress -v -timeout 40m

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
)

// waitRecorder keeps the status of one answer.
type waitRecorder struct {
	http.ResponseWriter
	status int
}

func (r *waitRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// oneOrder is the control plane of one machine, with one upgrade order.
type oneOrder struct {
	job   []relay.Job
	wrong *atomic.Int32
}

func (o *oneOrder) ClaimJobs(context.Context, []string, int, int) ([]relay.Job, error) {
	jobs := o.job
	o.job = nil
	return jobs, nil
}

func (o *oneOrder) RedeemJobCredential(context.Context, int64, int) (map[string][]byte, error) {
	return nil, relay.ErrJobClaimLost
}

func (o *oneOrder) ExtendJobClaim(context.Context, int64, int) (time.Time, error) {
	return time.Now().Add(time.Minute), nil
}

func (o *oneOrder) ReportJobResult(_ context.Context, _ int64, _ int, outcome, _, _ string) (bool, error) {
	if outcome != relay.OutcomeExecuted {
		o.wrong.Add(1)
	}
	return true, nil
}

func TestAFleetBehindOneAddressGetsItsBuild(t *testing.T) {
	size := 8
	if raw := os.Getenv("TRSTCTL_FLEET_SIM_AGENTS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			t.Fatalf("TRSTCTL_FLEET_SIM_AGENTS=%q", raw)
		}
		size = n
	}
	// Each download holds its place this long, as a slow link would.
	const transfer = 200 * time.Millisecond
	build := make([]byte, 1<<20)
	set := bulkhead.Default()
	t.Cleanup(set.Close)
	var refused atomic.Int32
	places := agentDownloads(set, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(transfer)
		_, _ = w.Write(build)
	}))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := &waitRecorder{ResponseWriter: w}
		places.ServeHTTP(recorded, r)
		if recorded.status == http.StatusTooManyRequests || recorded.status == http.StatusServiceUnavailable {
			refused.Add(1)
		}
	}))
	t.Cleanup(server.Close)

	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := crypto.ParsePublicKeyPEM(public)
	if err != nil {
		t.Fatal(err)
	}
	artifact := fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: server.URL + "/agent", SHA256: crypto.SHA256Hex(build)}
	if artifact.Signature, err = fleet.SignArtifact(artifact, "2.0.0", private); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(fleet.UpgradeIntent{CampaignID: "fleet", Round: 1, TargetVersion: "2.0.0", Artifacts: []fleet.Artifact{artifact}})
	if err != nil {
		t.Fatal(err)
	}
	var wrong, handed atomic.Int32
	var wg sync.WaitGroup
	began := time.Now()
	for range size {
		guard := upgradeguard.Layout{Root: t.TempDir()}
		if err := os.MkdirAll(guard.Inbox(), 0o700); err != nil {
			t.Fatal(err)
		}
		su := &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", Client: server.Client(), PublisherKeys: [][]byte{publisher.DER}}
		ch := &oneOrder{job: []relay.Job{{JobID: 1, Attempt: 1, Kind: relay.KindAgentUpgrade, Payload: payload}}, wrong: &wrong}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := relay.RunOnceSelfUpgradeOnly(t.Context(), ch, su, 1, 120); err != nil {
				t.Error(err)
			}
			if _, err := os.Stat(guard.RequestFile()); err == nil {
				handed.Add(1)
			}
		}()
	}
	wg.Wait()
	t.Logf("%d agents behind one address: %d handed to their guard in %s; told to wait %d times; %d failed orders",
		size, handed.Load(), time.Since(began).Round(time.Second), refused.Load(), wrong.Load())
	if int(handed.Load()) != size || wrong.Load() != 0 {
		t.Fatal("not every agent got its build")
	}
}
