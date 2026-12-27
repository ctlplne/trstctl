// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// B7: the executor census carries the reason the host exec profile could not
// be loaded, so the control plane can refuse host work bound to this agent by
// name instead of queuing rows it will never claim.
func TestExecutorCensusReportsAnUnloadableHostProfile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "openssl-real")
	if err := os.WriteFile(real, []byte("#!/bin/sh\n"), 0o755); err != nil { // #nosec G306 -- fixture executable written by this test (CWE-276)
		t.Fatal(err)
	}
	link := filepath.Join(dir, "openssl")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	write := func(name string, profile map[string]any) string {
		t.Helper()
		raw, _ := json.Marshal(profile)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	broken := write("broken.json", map[string]any{"allowed_roots": []string{dir}, "tls_probe_openssl": link})
	report := executorCensus(agentOptions{relayClaim: true, hostExecProfile: broken}, nil)
	if report.HostTLSProbe || !strings.Contains(report.HostProfileError, "symbolic link to") || !strings.Contains(report.HostProfileError, "openssl-real") {
		t.Fatalf("census for a symlinked probe = probe %v error %q, want the resolved path named", report.HostTLSProbe, report.HostProfileError)
	}

	// The work that needs the profile is off, as it is without one.
	for _, kind := range report.Kinds {
		if kind.Kind == relay.KindEndpointRenew && !slices.Contains(kind.MissingFlags, "--host-exec-profile") {
			t.Errorf("an agent that cannot load its profile reports %s as enabled", kind.Kind)
		}
	}
	// Putting the file in place is all it takes: the agent reads it again by itself.
	later := agentOptions{relayClaim: true, hostExecProfile: filepath.Join(dir, "later.json")}
	if _, waiting := retryHostExecProfile(later, nil); !waiting || !hostProfileUnread(later) {
		t.Fatal("a missing profile reads as loaded")
	}
	write("later.json", map[string]any{"allowed_roots": []string{dir}})
	if profile, waiting := retryHostExecProfile(later, nil); waiting || !slices.Equal(profile.AllowedRoots, []string{dir}) {
		t.Fatalf("the profile that appeared was not loaded: %v %+v", waiting, profile.AllowedRoots)
	}

	loaded := write("loaded.json", map[string]any{"allowed_roots": []string{dir}, "tls_probe_openssl": real})
	report = executorCensus(agentOptions{relayClaim: true, hostExecProfile: loaded}, nil)
	if !report.HostTLSProbe || report.HostProfileError != "" {
		t.Fatalf("census for a loadable profile = probe %v error %q", report.HostTLSProbe, report.HostProfileError)
	}
	// The store of predecessors has a default place, so an agent that runs with one must
	// not be reported as unable to roll back.
	for _, kind := range report.Kinds {
		if len(kind.MissingFlags) > 0 && (kind.Kind == relay.KindConnectorRollback || kind.Kind == relay.KindEndpointPurge) {
			t.Errorf("%s is reported as not enabled, for want of %v", kind.Kind, kind.MissingFlags)
		}
	}
	// The agent checks a post-quantum certificate itself, so a profile needs no OpenSSL for it.
	plain := write("plain.json", map[string]any{"allowed_roots": []string{dir}})
	if report = executorCensus(agentOptions{relayClaim: true, hostExecProfile: plain}, nil); !report.HostTLSProbe || report.HostProfileError != "" {
		t.Fatalf("census for a profile without OpenSSL = probe %v error %q", report.HostTLSProbe, report.HostProfileError)
	}
	if report = executorCensus(agentOptions{relayClaim: true}, nil); report.HostTLSProbe || report.HostProfileError != "" {
		t.Fatalf("census without a profile = probe %v error %q", report.HostTLSProbe, report.HostProfileError)
	}
}
