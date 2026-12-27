// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// bigRelease writes a release whose one build is too large for the buffers
// between a server and a reader that does not read.
func bigRelease(t *testing.T) (folder, path string) {
	t.Helper()
	folder = t.TempDir()
	release := filepath.Join(folder, "v1.0.0")
	if err := os.Mkdir(release, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(fleet.Manifest{Version: "v1.0.0", Artifacts: []fleet.ManifestEntry{
		{OS: "linux", Arch: "amd64", File: "agent", SHA256: strings.Repeat("a", 64), Signature: "s"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(release, fleet.ManifestName), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(release, "agent"), make([]byte, 64<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	return folder, fleet.ReleasePath + "v1.0.0/agent"
}

func TestASlowDownloadIsEnded(t *testing.T) {
	folder, path := bigRelease(t)
	mux := http.NewServeMux()
	mux.Handle("GET "+fleet.ReleasePath+"{version}/{file}", releaseDownloads(fleet.Releases{folder}, 1<<30, 300*time.Millisecond))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func(pause time.Duration) (int64, error) {
		resp, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		time.Sleep(pause)
		return io.Copy(io.Discard, resp.Body)
	}
	if n, err := get(0); err != nil || n != 64<<20 {
		t.Fatalf("a reader that keeps up got %d bytes, %v", n, err)
	}
	if n, err := get(2 * time.Second); err == nil {
		t.Fatalf("a reader that stopped for longer than allowed got all %d bytes", n)
	}
}

// Downloads have places of their own: with every one taken, the next is told to
// come back and signing in still answers.
func TestServedDownloadsDoNotTakeThePublicPool(t *testing.T) {
	folder, path := bigRelease(t)
	configs := bulkhead.DefaultConfigs()
	for i := range configs {
		switch configs[i].Name {
		case bulkhead.SubsystemAgentDownloads, bulkhead.SubsystemPublicHTTP:
			configs[i].Workers, configs[i].Queue = 1, 1
		}
	}
	pools := bulkhead.NewSet(configs...)
	t.Cleanup(pools.Close)
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AgentReleasesDir, d.Bulkhead = folder, pools
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	// Two readers that take the answer and then read nothing: one holds the
	// place, one waits for it.
	for range 2 {
		go func() {
			defer func() { done <- struct{}{} }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ts.URL+path, nil)
			if err != nil {
				return
			}
			resp, err := h.ts.Client().Do(req)
			if err != nil {
				return
			}
			defer func() { _ = resp.Body.Close() }()
			<-ctx.Done()
		}()
	}
	defer func() {
		cancel()
		<-done
		<-done
	}()
	pool := pools.Pool(bulkhead.SubsystemAgentDownloads)
	for deadline := time.Now().Add(20 * time.Second); pool.Stats().Queued < 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("downloads do not use their own pool: %+v", pool.Stats())
		}
	}
	resp, err := h.ts.Client().Get(h.ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "15" {
		t.Fatalf("beyond the bound: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	public, err := h.ts.Client().Get(h.ts.URL + "/auth/methods")
	if err != nil {
		t.Fatal(err)
	}
	_ = public.Body.Close()
	if public.StatusCode != http.StatusOK {
		t.Fatalf("the public pool while downloads are full: %d", public.StatusCode)
	}
}

// Going back to a release that left with a package upgrade names the download
// that holds it, and keeps the current rollout.
func TestServedGoingBackToAMissingReleaseSaysWhatToFetch(t *testing.T) {
	signer := newAgentReleaseSigner(t)
	operator := t.TempDir()
	signer.release(t, operator, "v1.0.0")
	signer.release(t, operator, "v1.1.0")
	h := newServedHarness(t, config.Protocols{}, withAgentChannel, func(d *Deps) {
		d.AgentReleasesDir, d.AgentUpgradePublisherKeyFile = operator, signer.keyFile
	})
	prepareServedAgentTenant(t, h)
	tok := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:write", "agents:relay.grant")
	post := func(key string, body map[string]any) (int, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-campaign", tok, key, body)
		return status, string(raw)
	}
	if status, raw := post("first", map[string]any{"release": "v1.0.0"}); status != http.StatusCreated {
		t.Fatalf("open: %d %s", status, raw)
	}
	if status, raw := post("not-here", map[string]any{"go_back": true, "target_version": "v0.9.0"}); status != http.StatusConflict ||
		!strings.Contains(raw, "trstctl-agent-releases_0.9.0.tar.gz") || !strings.Contains(raw, operator) {
		t.Fatalf("a release that is not here: %d %s", status, raw)
	}
	if status, raw := post("by-name", map[string]any{"go_back": true, "release": "v0.9.0"}); status != http.StatusNotFound ||
		!strings.Contains(raw, "trstctl-agent-releases_0.9.0.tar.gz") {
		t.Fatalf("named: %d %s", status, raw)
	}
	c, _, err := h.store.LatestAgentUpgradeCampaign(t.Context(), h.tenant)
	if err != nil || c.Status != fleet.StatePending {
		t.Fatalf("a refused return ended the rollout: %+v %v", c.Status, err)
	}
}

type agentReleaseSigner struct {
	private []byte
	keyFile string
}

func newAgentReleaseSigner(t *testing.T) agentReleaseSigner {
	t.Helper()
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "publisher.pub")
	if err := os.WriteFile(keyFile, public, 0o600); err != nil {
		t.Fatal(err)
	}
	return agentReleaseSigner{private: private, keyFile: keyFile}
}

func (s agentReleaseSigner) release(t *testing.T, folder, version string) {
	t.Helper()
	build := []byte("agent " + version)
	artifact := fleet.Artifact{OS: "linux", Arch: "amd64", SHA256: crypto.SHA256Hex(build)}
	signature, err := fleet.SignArtifact(artifact, version, s.private)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(fleet.Manifest{Version: version, Artifacts: []fleet.ManifestEntry{
		{OS: "linux", Arch: "amd64", File: "agent", SHA256: artifact.SHA256, Signature: signature}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(folder, version), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{fleet.ManifestName: manifest, "agent": build} {
		if err := os.WriteFile(filepath.Join(folder, version, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
