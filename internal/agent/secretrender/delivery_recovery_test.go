// SPDX-License-Identifier: BUSL-1.1

package secretrender

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// The hook fails until its own service is available. Use the test executable so
// the fixture needs no shell, signals or platform-specific reload command.
func TestDeliveryReloadHelper(t *testing.T) {
	if os.Getenv("TRSTCTL_TEST_RENDER_RELOAD") != "1" {
		return
	}
	if _, err := os.Stat("ready"); err != nil {
		t.Fatal("application unavailable")
	}
	if err := os.WriteFile("loaded", []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
}

type deliveryRecorder struct {
	refuse string
	calls  []report
}

func (r *deliveryRecorder) Report(_ context.Context, _ string, state string, versions map[string]int) error {
	r.calls = append(r.calls, report{state, versions["reader"]})
	if r.refuse == state {
		return errors.New("temporary report outage")
	}
	return nil
}

type deliveryCase struct {
	cfg       Config
	file, dir string
	src       *fakeSource
	reporter  *deliveryRecorder
	probes    atomic.Int32
	unhealthy atomic.Bool
}

func deliveryFixture(t *testing.T) *deliveryCase {
	t.Helper()
	d := &deliveryCase{dir: t.TempDir(), src: &fakeSource{values: map[string]string{}, versions: map[string]int{}}, reporter: &deliveryRecorder{}}
	d.file = filepath.Join(d.dir, "app")
	d.src.set("reader", "synthetic-one")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.probes.Add(1)
		if d.unhealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The hook inherits this isolated directory, never a path from the environment.
	t.Chdir(d.dir)
	t.Setenv("TRSTCTL_TEST_RENDER_RELOAD", "1")
	d.cfg = Config{Server: "unused", Consumer: "orders", TokenFile: "unused", StateDir: filepath.Join(d.dir, "state"), Freshness: time.Minute, Templates: []Template{{
		Name: "report", Destination: d.file, Text: "{{ secret \"reader\" }}", Reload: Hook{Command: []string{exe, "-test.run=^TestDeliveryReloadHelper$"}}, Verify: Verify{URL: srv.URL, Timeout: time.Nanosecond},
	}}}
	return d
}

func (d *deliveryCase) marker(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.dir, name), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
}
func (d *deliveryCase) pass(t *testing.T) {
	t.Helper()
	// Every pass starts with an empty process and the prior on-disk state.
	r, err := New(d.cfg, d.src, d.reporter, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Once(t.Context())
	raw, err := os.ReadFile(r.statePath(d.cfg.Templates[0]))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || bytes.Contains(raw, []byte("synthetic-")) {
		t.Fatal("invalid state or credential persisted")
	}
}
func (d *deliveryCase) expect(t *testing.T, calls ...report) {
	t.Helper()
	if !slices.Equal(d.reporter.calls, calls) {
		t.Fatalf("reports %v, want %v", d.reporter.calls, calls)
	}
}
func (d *deliveryCase) checkReload(t *testing.T, want bool) {
	t.Helper()
	_, err := os.Stat(filepath.Join(d.dir, "loaded"))
	if want && err != nil || !want && !os.IsNotExist(err) {
		t.Fatalf("reload=%v, want %v", err == nil, want)
	}
}

func TestDeliveryRetriesReloadBeforeVerifying(t *testing.T) {
	d := deliveryFixture(t)
	d.pass(t)
	info, err := os.Stat(d.file)
	if err != nil {
		t.Fatal(err)
	}
	d.pass(t)
	if d.probes.Load() != 0 {
		t.Fatal("a verification ran while the reload hook was still failing")
	}
	d.expect(t, report{"injected", 1})
	d.marker(t, "ready")
	d.pass(t)
	d.checkReload(t, true)
	d.expect(t, report{"injected", 1}, report{"verified", 1})
	same, err := os.Stat(d.file)
	if err != nil || !os.SameFile(info, same) {
		t.Fatal("retry replaced an unchanged credential file")
	}
	if err := os.Remove(filepath.Join(d.dir, "loaded")); err != nil {
		t.Fatal(err)
	}
	d.pass(t)
	d.checkReload(t, false)
	if d.probes.Load() != 1 {
		t.Fatal("the completed decision was probed again")
	}
	d.expect(t, report{"injected", 1}, report{"verified", 1})
}

func TestDeliveryRetriesFailedReportsInOrder(t *testing.T) {
	for _, state := range []string{"injected", "verified"} {
		t.Run(state, func(t *testing.T) {
			d := deliveryFixture(t)
			d.marker(t, "ready")
			d.reporter.refuse = state
			d.pass(t)
			d.checkReload(t, true)
			if err := os.Remove(filepath.Join(d.dir, "loaded")); err != nil {
				t.Fatal(err)
			}
			d.reporter.refuse = ""
			d.pass(t)
			d.pass(t)
			d.checkReload(t, false)
			if state == "injected" {
				d.expect(t, report{"injected", 1}, report{"injected", 1}, report{"verified", 1})
			} else {
				d.expect(t, report{"injected", 1}, report{"verified", 1}, report{"verified", 1})
			}
		})
	}
}

func TestDeliverySupersedesUnsentReports(t *testing.T) {
	d := deliveryFixture(t)
	d.marker(t, "ready")
	d.reporter.refuse = "verified"
	d.pass(t)
	d.src.set("reader", "synthetic-two")
	d.reporter.refuse = ""
	d.pass(t)
	d.expect(t, report{"injected", 1}, report{"verified", 1}, report{"injected", 2}, report{"verified", 2})
}

func TestDeliveryNoProbeRetriesReloadAndRemoval(t *testing.T) {
	d := deliveryFixture(t)
	d.cfg.Templates[0].Verify = Verify{}
	d.pass(t)
	d.marker(t, "ready")
	d.pass(t)
	d.checkReload(t, true)
	for _, name := range []string{"ready", "loaded"} {
		if err := os.Remove(filepath.Join(d.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	d.src.down = true
	d.cfg.Freshness = time.Nanosecond
	d.pass(t)
	if _, err := os.Stat(d.file); !os.IsNotExist(err) {
		t.Fatal("stale file was not removed")
	}
	d.marker(t, "ready")
	d.pass(t)
	d.checkReload(t, true)
	if err := os.Remove(filepath.Join(d.dir, "loaded")); err != nil {
		t.Fatal(err)
	}
	d.pass(t)
	d.checkReload(t, false)
	d.expect(t, report{"injected", 1})
}

func TestDeliveryUpgradeRecoversUnverifiedWrite(t *testing.T) {
	d := deliveryFixture(t)
	d.pass(t)
	state := filepath.Join(d.cfg.StateDir, "report.json")
	legacy := []byte(`{"versions":{"reader":1},"written_at":"2026-12-01T10:00:00Z","verified":false}`)
	if err := os.WriteFile(state, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	d.marker(t, "ready")
	d.pass(t)
	d.checkReload(t, true)
	if d.probes.Load() != 1 {
		t.Fatal("unverified legacy reload did not require proof")
	}
}

func TestDeliveryFailedConfirmationNeedsFreshProof(t *testing.T) {
	d := deliveryFixture(t)
	d.marker(t, "ready")
	d.reporter.refuse = "verified"
	d.pass(t)
	d.reporter.refuse = ""
	d.unhealthy.Store(true)
	d.pass(t)
	d.expect(t, report{"injected", 1}, report{"verified", 1})
	d.unhealthy.Store(false)
	// Not an exact count: a clock that ticks coarsely lets a failing probe repeat.
	before := d.probes.Load()
	d.pass(t)
	d.expect(t, report{"injected", 1}, report{"verified", 1}, report{"verified", 1})
	if d.probes.Load() == before {
		t.Fatal("the retry did not ask the application for fresh proof")
	}
}

func TestDeliveryChangedScopeMustStartOver(t *testing.T) {
	d := deliveryFixture(t)
	d.marker(t, "ready")
	d.reporter.refuse = "verified"
	d.pass(t)
	d.reporter.refuse = ""
	d.cfg.Consumer = "another-app"
	d.unhealthy.Store(true)
	d.pass(t)
	d.expect(t, report{"injected", 1}, report{"verified", 1}, report{"injected", 1})
	d.unhealthy.Store(false)
	d.pass(t)
	d.expect(t, report{"injected", 1}, report{"verified", 1}, report{"injected", 1}, report{"verified", 1})
}

func TestDeliveryLegacyReceiptIsNotProofForOtherDestination(t *testing.T) {
	d := deliveryFixture(t)
	d.marker(t, "ready")
	d.pass(t)
	state := filepath.Join(d.cfg.StateDir, "report.json")
	if err := os.WriteFile(state, []byte(`{"versions":{"reader":1},"written_at":"2026-12-01T10:00:00Z","verified":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(d.dir, "unrelated")
	if err := os.WriteFile(other, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	d.cfg.Templates[0].Destination = other
	d.pass(t)
	got, err := os.ReadFile("unrelated")
	if err != nil || !bytes.Equal(got, []byte("synthetic-one")) {
		t.Fatal("legacy state reported an unrelated file as delivered")
	}
}

func TestDeliveryRemovalCannotCrossDestinations(t *testing.T) {
	d := deliveryFixture(t)
	d.marker(t, "ready")
	d.pass(t)
	other := filepath.Join(d.dir, "new")
	if err := os.WriteFile(other, []byte("test file"), 0600); err != nil {
		t.Fatal(err)
	}
	d.cfg.Templates[0].Destination = other
	d.src.down = true
	d.cfg.Freshness = time.Nanosecond
	d.pass(t)
	if _, err := os.Stat(other); err != nil {
		t.Fatal("previous destination's timeout removed the new destination")
	}
}
