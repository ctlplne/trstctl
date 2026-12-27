// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package main

// The agent as a Windows service, upgraded by its own guard. The machine needs
// an administrator and can be thrown away: the test installs the service
// trstctlAgent and the upgrade consent under ProgramData. A stand-in plays the
// control plane: it hands out one order at a time, serves the builds and keeps
// what the agent says in its heartbeats.
//
//	TRSTCTL_WINDOWS_UPGRADE_PROOF=1 go test ./cmd/trstctl-agent -run '^TestWindowsServiceUpgradeProof$' -v -timeout 30m

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	"trstctl.com/trstctl/internal/agent/winservice"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

type standInControlPlane struct {
	blockedJobChannel
	t       *testing.T
	mu      sync.Mutex
	pending *transport.ClaimedJob
	claimed bool
	version string
	last    fleet.Outcome
	ready   bool
	reason  string
}

func (s *standInControlPlane) Heartbeat(_ context.Context, request *transport.HeartbeatRequest) (*transport.HeartbeatResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version = request.Version
	if request.Executors != nil && request.Executors.Upgrade != nil {
		report := request.Executors.Upgrade
		s.ready, s.reason = report.Ready, report.Reason
		if report.Last != nil {
			s.last = *report.Last
		}
	}
	return &transport.HeartbeatResponse{TenantID: "tenant-a", NextHeartbeatSeconds: 2}, nil
}

func (s *standInControlPlane) ClaimJobs(context.Context, *transport.ClaimJobsRequest) (*transport.ClaimJobsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil || s.claimed {
		return &transport.ClaimJobsResponse{}, nil
	}
	s.claimed = true
	return &transport.ClaimJobsResponse{Jobs: []transport.ClaimedJob{*s.pending}}, nil
}

func (s *standInControlPlane) ReportJobResult(_ context.Context, request *transport.ReportJobResultRequest) (*transport.ReportJobResultResponse, error) {
	if request.Outcome != transport.JobOutcomeExtend {
		s.t.Logf("the agent reports job %d: %s %s", request.JobID, request.Outcome, request.Detail)
	}
	return &transport.ReportJobResultResponse{Accepted: true, ReceiptRecorded: true, LeaseRemainingMillis: 60_000,
		LeaseExpiresUnix: time.Now().Add(time.Minute).Unix()}, nil
}

type windowsProof struct {
	t       *testing.T
	dir     string
	binary  string
	cp      *standInControlPlane
	layout  upgradeguard.Layout
	private []byte
	address string // of the builds
	orders  int
}

func (p *windowsProof) run(name string, args ...string) string {
	p.t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- the test runs this machine's tools and the programs it built (CWE-78)
	if err != nil {
		p.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (p *windowsProof) show(name string, args ...string) {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- the test runs this machine's tools and the programs it built (CWE-78)
	p.t.Logf("$ %s %s (%v)\n%s", name, strings.Join(args, " "), err, out)
}

// build compiles one release into the folder that the stand-in serves.
func (p *windowsProof) build(version, mode string) {
	p.t.Helper()
	out := filepath.Join(p.dir, "releases", version, "agent.exe")
	pkg, flags := ".", "-X trstctl.com/trstctl/internal/buildinfo.version="+version
	if mode != "" {
		pkg, flags = "./testdata/brokenbuild", "-X main.version="+version+" -X main.mode="+mode
	}
	p.run("go", "build", "-trimpath", "-ldflags", flags, "-o", out, pkg)
}

func (p *windowsProof) order(version string) {
	p.t.Helper()
	raw, err := os.ReadFile(filepath.Join(p.dir, "releases", version, "agent.exe")) // #nosec G304 -- built by this test (CWE-22)
	if err != nil {
		p.t.Fatal(err)
	}
	artifact := fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: crypto.SHA256Hex(raw),
		URL: p.address + fleet.ReleasePath + version + "/agent.exe"}
	if artifact.Signature, err = fleet.SignArtifact(artifact, version, p.private); err != nil {
		p.t.Fatal(err)
	}
	p.orders++
	payload, err := json.Marshal(fleet.UpgradeIntent{CampaignID: "proof-" + version, Round: 1, Ring: "canary",
		TargetVersion: version, Artifacts: []fleet.Artifact{artifact}})
	if err != nil {
		p.t.Fatal(err)
	}
	p.cp.mu.Lock()
	defer p.cp.mu.Unlock()
	p.cp.pending, p.cp.claimed = &transport.ClaimedJob{JobID: int64(p.orders), Attempt: 1, Kind: "agent.upgrade",
		Payload: payload, LeaseRemainingMillis: 60_000, LeaseExpiresUnix: time.Now().Add(time.Minute).Unix()}, false
}

func (p *windowsProof) wait(what string, limit time.Duration, done func() bool) {
	p.t.Helper()
	began := time.Now()
	for !done() {
		if time.Since(began) > limit {
			p.cp.mu.Lock()
			version, ready, reason, last := p.cp.version, p.cp.ready, p.cp.reason, p.cp.last
			p.cp.mu.Unlock()
			p.t.Fatalf("%s: not after %s. The agent last said: release %q, ready %v %q, last upgrade %+v", what, limit, version, ready, reason, last)
		}
		time.Sleep(time.Second)
	}
	p.t.Logf("%s after %s", what, time.Since(began).Round(time.Second))
}

// settled says that the service runs release, and the guard settled the order
// of ordered with status.
func (p *windowsProof) settled(release, ordered, status string) func() bool {
	return func() bool {
		p.cp.mu.Lock()
		defer p.cp.mu.Unlock()
		return p.cp.version == release && p.cp.last.Version == ordered && p.cp.last.Status == status
	}
}

func (p *windowsProof) installed() string {
	p.t.Helper()
	return p.run(p.binary, "--version")
}

// diagnose writes what the guard and the service know, for a failed run.
func (p *windowsProof) diagnose() {
	for _, path := range []string{filepath.Join(p.layout.State(), "guard.log"), filepath.Join(p.layout.State(), "journal.json"),
		filepath.Join(p.layout.Outbox(), "result.json"), filepath.Join(p.layout.Inbox(), "health.json"),
		upgradeguard.DefaultConsentFile()} {
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed names of the guard (CWE-22)
		p.t.Logf("%s (%v):\n%s", path, err, raw)
	}
	p.show("sc.exe", "queryex", winservice.DefaultServiceName)
	p.show("schtasks.exe", "/Query", "/TN", guardTask, "/V", "/FO", "LIST")
	p.show("tasklist.exe")
	p.show("wevtutil.exe", "qe", "System", "/c:20", "/rd:true", "/f:text", "/q:*[System[Provider[@Name='Service Control Manager']]]")
}

func TestWindowsServiceUpgradeProof(t *testing.T) {
	if os.Getenv("TRSTCTL_WINDOWS_UPGRADE_PROOF") != "1" {
		t.Skip("needs a disposable Windows machine and an administrator: set TRSTCTL_WINDOWS_UPGRADE_PROOF=1")
	}
	// Not t.TempDir: the service holds its program until it is removed.
	dir, err := os.MkdirTemp("", "trstctl-upgrade-proof-")
	if err != nil {
		t.Fatal(err)
	}
	p := &windowsProof{t: t, dir: dir, binary: filepath.Join(dir, "bin", "trstctl-agent.exe"),
		layout: upgradeguard.DefaultLayout(), cp: &standInControlPlane{t: t}}
	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil { // #nosec G703 -- under the folder that this test made (CWE-22)
			t.Fatal(err)
		}
		return path
	}
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	p.private = private
	publisher := write("publisher.pub", public)

	// The stand-in: the agent channel, and the builds under the address that
	// the agent enrolls at.
	ca, err := mtls.NewCA("windows-upgrade-proof-ca")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := mtls.GenerateAgentKey("windows-proof")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := identity.CSR()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ca.SignClientCSRWithTenant(csr, "tenant-a", nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.UseCertificate(chain); err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := filepath.Join(dir, "state", "agent.key"), filepath.Join(dir, "state", "agent.crt")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := identity.Save(keyPath, certPath); err != nil {
		t.Fatal(err)
	}
	caPath := write("agent-ca.pem", ca.BundlePEM())
	creds, err := ca.ServerCredentials([]string{"agent.trstctl.local"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := transport.NewServer(creds, p.cp)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	files := httptest.NewTLSServer(http.StripPrefix(fleet.ReleasePath, http.FileServer(http.Dir(filepath.Join(dir, "releases")))))
	t.Cleanup(files.Close)
	p.address = files.URL
	enrollCA := write("enroll-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: files.Certificate().Raw}))

	for _, release := range []string{"v9.0.0", "v9.1.0"} {
		p.build(release, "")
	}
	p.build("v9.2.0", "crashes")
	p.build("v9.3.0", "mute")
	installed, err := os.ReadFile(filepath.Join(dir, "releases", "v9.0.0", "agent.exe")) // #nosec G304 -- built by this test (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join("bin", "trstctl-agent.exe"), installed)

	t.Cleanup(func() {
		if t.Failed() {
			p.diagnose()
		}
		p.show("sc.exe", "stop", winservice.DefaultServiceName)
		p.show("taskkill.exe", "/F", "/IM", "launcher.exe")
		p.show("sc.exe", "delete", winservice.DefaultServiceName)
		p.show("schtasks.exe", "/Delete", "/TN", guardTask, "/F")
		_ = os.RemoveAll(p.layout.Root)
		_ = os.Remove(upgradeguard.DefaultConsentFile())
		time.Sleep(3 * time.Second)
		_ = os.RemoveAll(dir)
	})
	// The owner's consent, then the service.
	t.Log(p.run(p.binary, "upgrade-setup", "--allow", "--key", publisher))
	t.Log(p.run(p.binary, "--service", "install", "--enroll-url", files.URL, "--enroll-ca-bundle", enrollCA,
		"--ca-bundle", caPath, "--server", listener.Addr().String(), "--server-name", "agent.trstctl.local",
		"--name", "windows-proof", "--key", keyPath, "--cert", certPath))
	p.run("sc.exe", "start", winservice.DefaultServiceName)
	p.wait("the service connects, ready for upgrades", 2*time.Minute, func() bool {
		p.cp.mu.Lock()
		defer p.cp.mu.Unlock()
		return p.cp.version == "v9.0.0" && p.cp.ready
	})

	p.order("v9.1.0")
	p.wait("a good build is installed", 6*time.Minute, p.settled("v9.1.0", "v9.1.0", upgradeguard.ResultUpgraded))

	p.order("v9.2.0")
	p.wait("a build that crashes is taken back", 8*time.Minute, p.settled("v9.1.0", "v9.2.0", upgradeguard.ResultRolledBack))
	if got := p.installed(); !strings.Contains(got, "v9.1.0") {
		t.Fatalf("after the crashing build: %s", got)
	}

	// A build that never connects, with the guard cut off while it watches, as
	// a power cut would. The task that runs at the next start finishes it.
	p.order("v9.3.0")
	p.wait("the guard watches the build that never connects", 3*time.Minute, func() bool {
		raw, err := os.ReadFile(filepath.Join(p.layout.State(), "journal.json")) // #nosec G304 -- fixed name of the guard (CWE-22)
		return err == nil && strings.Contains(string(raw), `"phase":"watching"`) && strings.Contains(string(raw), "v9.3.0")
	})
	p.run("taskkill.exe", "/F", "/IM", "launcher.exe")
	if got := p.installed(); !strings.Contains(got, "v9.3.0") {
		t.Fatalf("cut while watching, the installed program is %s", got)
	}
	p.run("schtasks.exe", "/Run", "/TN", guardTask)
	p.wait("the guard started again takes it back", 9*time.Minute, p.settled("v9.1.0", "v9.3.0", upgradeguard.ResultRolledBack))
	if got := p.installed(); !strings.Contains(got, "v9.1.0") {
		t.Fatalf("after the cut: %s", got)
	}
	t.Log("WINDOWS_AGENT_UPGRADE_OK")
}
