// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package main

// The agent as a Windows service, upgraded by its own guard. The machine needs
// an administrator and can be thrown away: the test installs the service
// trstctl-agent and the upgrade consent under ProgramData. Its own files lie
// there too, closed to all but Local System and Administrators, as the files of
// an installed agent are: the service refuses a key or a CA bundle that another
// account may change, and everything under a user's profile is such a file.
// A stand-in plays the
// control plane: it hands out one order at a time, serves the builds and keeps
// what the agent says in its heartbeats.
//
//	TRSTCTL_WINDOWS_UPGRADE_PROOF=1 go test ./cmd/trstctl-agent -run '^TestWindowsServiceUpgradeProof$' -v -timeout 30m

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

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
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 G702 -- the test runs this machine's tools and the programs it built (CWE-78)
	if err != nil {
		p.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (p *windowsProof) show(name string, args ...string) {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 G702 -- the test runs this machine's tools and the programs it built (CWE-78)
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
	p.t.Logf("waiting up to %s until %s", limit, what)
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

// closeToOthers gives dir and all in it to Administrators, for Local System and
// Administrators alone.
func (p *windowsProof) closeToOthers(dir string) {
	p.t.Helper()
	p.run("icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/q")
	p.run("icacls.exe", filepath.Join(dir, "*"), "/reset", "/t", "/q")
	p.run("icacls.exe", dir, "/setowner", "*S-1-5-32-544", "/t", "/q")
}

func serviceLogFile() string {
	return filepath.Join(os.Getenv("ProgramData"), "trstctl", "logs", "agent.log")
}

// events are the agent's entries in the Application log, newest first.
func (p *windowsProof) events() string {
	out, err := exec.Command("wevtutil.exe", "qe", "Application", "/c:60", "/rd:true", "/f:text", // #nosec G204 -- fixed query of this machine's event log (CWE-78)
		"/q:*[System[Provider[@Name='trstctl-agent']]]").CombinedOutput()
	if err != nil {
		return fmt.Sprintf("the events could not be read: %v\n%s", err, out)
	}
	return string(out)
}

func (p *windowsProof) file(path string) {
	raw, err := os.ReadFile(path) // #nosec G304 -- names of this test and of the guard (CWE-22)
	p.t.Logf("%s (%v):\n%s", path, err, raw)
}

// serviceCommand is the command line that the service starts with, without the
// verb that makes it a service.
func (p *windowsProof) serviceCommand() (string, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(winservice.DefaultServiceName)
	if err != nil {
		return "", err
	}
	defer func() { _ = service.Close() }()
	config, err := service.Config()
	if err != nil {
		return "", err
	}
	p.t.Logf("the service starts: %s", config.BinaryPathName)
	return strings.Replace(config.BinaryPathName, " --service=run", "", 1), nil
}

// foreground runs the service's program with the service's arguments where its
// output can be seen: as Local System by a scheduled task, then as the user of
// this test, each for a limited time.
func (p *windowsProof) foreground() {
	line, err := p.serviceCommand()
	if err != nil {
		p.t.Logf("the service's command line cannot be read: %v", err)
		return
	}
	p.show("sc.exe", "stop", winservice.DefaultServiceName)
	const task = "trstctl-proof-foreground"
	script, output := filepath.Join(p.dir, "foreground.cmd"), filepath.Join(p.dir, "foreground.txt")
	content := "@echo off\r\n" + strings.ReplaceAll(line, "%", "%%") + " > \"" + output + "\" 2>&1\r\n" +
		"echo exit code %errorlevel% >> \"" + output + "\"\r\n"
	if err := os.WriteFile(script, []byte(content), 0o600); err != nil {
		p.t.Log(err)
		return
	}
	p.show("schtasks.exe", "/Create", "/TN", task, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/TR", script, "/F")
	p.show("schtasks.exe", "/Run", "/TN", task)
	p.t.Log("waiting 45s for the program to run as Local System")
	time.Sleep(45 * time.Second)
	p.show("schtasks.exe", "/End", "/TN", task)
	p.show("taskkill.exe", "/F", "/IM", "trstctl-agent.exe")
	p.show("schtasks.exe", "/Delete", "/TN", task, "/F")
	p.file(output)

	p.t.Log("waiting 30s for the program to run as the user of this test")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary) // #nosec G204 -- the program this test built (CWE-78)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	p.t.Logf("in the foreground as the test's user (%v):\n%s", err, out)
}

// diagnose writes what the service and the guard know, for a failed run.
func (p *windowsProof) diagnose() {
	logs := serviceLogFile()
	for _, path := range []string{logs + ".1", logs, filepath.Join(filepath.Dir(logs), "agent-crash.log"),
		filepath.Join(p.dir, "state", "logs", "agent.log"),
		filepath.Join(p.layout.State(), "guard.log"), filepath.Join(p.layout.State(), "journal.json"),
		filepath.Join(p.layout.Outbox(), "result.json"), filepath.Join(p.layout.Inbox(), "health.json"),
		upgradeguard.DefaultConsentFile()} {
		p.file(path)
	}
	p.t.Logf("events of the source trstctl-agent:\n%s", p.events())
	p.show("sc.exe", "queryex", winservice.DefaultServiceName)
	p.show("sc.exe", "qc", winservice.DefaultServiceName, "8192")
	p.show("icacls.exe", p.dir, "/t")
	p.show("icacls.exe", filepath.Join(os.Getenv("ProgramData"), "trstctl"), "/t")
	p.show("schtasks.exe", "/Query", "/TN", guardTask, "/V", "/FO", "LIST")
	p.show("tasklist.exe")
	p.show("wevtutil.exe", "qe", "System", "/c:20", "/rd:true", "/f:text", "/q:*[System[Provider[@Name='Service Control Manager']]]")
	p.foreground()
}

// consentStaysWithdrawn withdraws the consent, plays what a repair of the
// installer writes, and then lets an ordinary account change the file.
func (p *windowsProof) consentStaysWithdrawn() {
	p.t.Helper()
	key, existed, err := registry.CreateKey(registry.LOCAL_MACHINE, installerKey, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() {
		_ = key.Close()
		if !existed {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, installerKey)
		}
	}()
	// The installer's memory of ALLOWUPGRADES=1.
	if err := key.SetStringValue("AllowUpgrades", "1"); err != nil {
		p.t.Fatal(err)
	}
	p.t.Log(p.run(p.binary, "upgrade-setup", "--off"))
	if remembered, _, err := key.GetStringValue("AllowUpgrades"); err != nil || remembered != "0" {
		p.t.Fatalf("after --off the installer remembers %q (%v), want 0", remembered, err)
	}
	consent := upgradeguard.DefaultConsentFile()
	createIniLine(p.t, consent, "upgrade", "allow", "yes")
	p.file(consent)
	if got, err := upgradeguard.ReadConsent(consent); err != nil || got.Allow {
		p.t.Fatalf("after --off and what a repair writes: %+v %v", got, err)
	}
	p.t.Log("WINDOWS_AGENT_CONSENT_STAYS_WITHDRAWN")
	p.run("icacls.exe", consent, "/grant", "*S-1-5-32-545:(M)")
	if got, err := upgradeguard.ReadConsent(consent); err == nil {
		p.t.Fatalf("a consent file that every user may change counts: %+v", got)
	} else {
		p.t.Logf("a consent file of an ordinary account is refused: %v", err)
	}
	p.t.Log("WINDOWS_AGENT_CONSENT_OF_A_USER_REFUSED")
}

// createIniLine writes what the installer's action createLine writes: the line,
// only when its section does not have the key yet, through the same functions.
func createIniLine(t *testing.T, path, section, key, value string) {
	t.Helper()
	text := func(s string) uintptr {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return uintptr(unsafe.Pointer(p)) // #nosec G103 -- the argument of a Windows call (CWE-242)
	}
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	found := make([]uint16, 16)
	n, _, _ := kernel.NewProc("GetPrivateProfileStringW").Call(text(section), text(key), text(""),
		uintptr(unsafe.Pointer(&found[0])), uintptr(len(found)), text(path)) // #nosec G103 -- the buffer of a Windows call (CWE-242)
	if n != 0 {
		return
	}
	if ok, _, err := kernel.NewProc("WritePrivateProfileStringW").Call(text(section), text(key), text(value), text(path)); ok == 0 {
		t.Fatal(err)
	}
}

func TestWindowsServiceUpgradeProof(t *testing.T) {
	if os.Getenv("TRSTCTL_WINDOWS_UPGRADE_PROOF") != "1" {
		t.Skip("needs a disposable Windows machine and an administrator: set TRSTCTL_WINDOWS_UPGRADE_PROOF=1")
	}
	// Not t.TempDir: the service holds its program until it is removed.
	dir, err := os.MkdirTemp(os.Getenv("ProgramData"), "trstctl-upgrade-proof-")
	if err != nil {
		t.Fatal(err)
	}
	p := &windowsProof{t: t, dir: dir, binary: filepath.Join(dir, "bin", "trstctl-agent.exe"),
		layout: upgradeguard.DefaultLayout(), cp: &standInControlPlane{t: t}}
	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // #nosec G703 -- a folder that this test made (CWE-22)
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
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil { // #nosec G703 -- a folder that this test made (CWE-22)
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
	installed, err := os.ReadFile(filepath.Join(dir, "releases", "v9.0.0", "agent.exe")) // #nosec G304 G703 -- built by this test (CWE-22)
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
		p.show(p.binary, "--service", "uninstall")
		p.show("sc.exe", "delete", winservice.DefaultServiceName)
		p.show("schtasks.exe", "/Delete", "/TN", guardTask, "/F")
		_ = os.RemoveAll(p.layout.Root)
		_ = os.Remove(upgradeguard.DefaultConsentFile())
		time.Sleep(3 * time.Second)
		_ = os.RemoveAll(dir) // #nosec G703 -- the folder that this test made (CWE-22)
	})
	p.closeToOthers(dir)
	// The owner's consent, then the service.
	t.Log(p.run(p.binary, "upgrade-setup", "--allow", "--key", publisher))
	t.Log(p.run(p.binary, "--service", "install", "--enroll-url", files.URL, "--enroll-ca-bundle", enrollCA,
		"--ca-bundle", caPath, "--server", listener.Addr().String(), "--server-name", "agent.trstctl.local",
		"--name", "windows-proof", "--key", keyPath, "--cert", certPath))
	p.run("sc.exe", "start", winservice.DefaultServiceName)
	connected := func() bool {
		p.cp.mu.Lock()
		defer p.cp.mu.Unlock()
		return p.cp.version == "v9.0.0" && p.cp.ready
	}
	p.wait("the service connects, ready for upgrades", 2*time.Minute, connected)

	// A start that fails says why, in the log and in the event log.
	p.run("sc.exe", "stop", winservice.DefaultServiceName)
	p.wait("the service has stopped", time.Minute, func() bool {
		return strings.Contains(p.run("sc.exe", "query", winservice.DefaultServiceName), "STOPPED")
	})
	if err := os.Rename(caPath, caPath+".away"); err != nil {
		t.Fatal(err)
	}
	p.run("sc.exe", "start", winservice.DefaultServiceName)
	p.wait("the event log names why the service ended", time.Minute, func() bool {
		events := p.events()
		return strings.Contains(events, "ended with an error") && strings.Contains(events, "CA bundle")
	})
	if err := os.Rename(caPath+".away", caPath); err != nil {
		t.Fatal(err)
	}
	p.cp.mu.Lock()
	p.cp.version, p.cp.ready = "", false
	p.cp.mu.Unlock()
	// The service manager may have started it again by itself.
	p.show("sc.exe", "start", winservice.DefaultServiceName)
	p.wait("the service connects again", 3*time.Minute, connected)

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
	events := p.events()
	for _, want := range []string{"started. Control plane: " + listener.Addr().String(), "trstctl agent stopped.",
		"Upgrade from v9.0.0 to v9.1.0 begun.", "Upgraded to v9.1.0.", "rolled back to v9.1.0"} {
		if !strings.Contains(events, want) {
			t.Errorf("the event log misses %q:\n%s", want, events)
		}
	}
	p.consentStaysWithdrawn()
	raw, err := os.ReadFile(serviceLogFile()) // #nosec G304 -- the agent's log (CWE-22)
	if err != nil || !strings.Contains(string(raw), "trstctl-agent: connected to ") {
		t.Errorf("the service's log %s (%v) misses the connection:\n%s", serviceLogFile(), err, raw)
	}
	if !t.Failed() {
		t.Log("WINDOWS_AGENT_UPGRADE_OK")
	}
}
