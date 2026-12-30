// SPDX-License-Identifier: BUSL-1.1

package upgradeguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

// A build is a file that names its version and, after a space, how it behaves
// once the service starts it: good, crashes (a new process at every look),
// mute (runs, never connects) or once (one heartbeat, then it dies).
type machine struct {
	t        *testing.T
	layout   Layout
	binary   string
	keyPEM   []byte
	consent  Consent
	restarts int
	stop     func()
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	dir := t.TempDir()
	priv, pubPEM, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{t: t, layout: Layout{Root: filepath.Join(dir, "upgrade")}, binary: filepath.Join(dir, "trstctl-agent"), keyPEM: priv}
	pub := filepath.Join(dir, "publisher.pub")
	if err := os.WriteFile(pub, pubPEM, 0o644); err != nil { // #nosec G306 -- a public key, which everybody may read (CWE-276)
		t.Fatal(err)
	}
	m.consent = Consent{Allow: true, PublisherKeyFile: pub}
	if err := os.WriteFile(m.binary, []byte("v1.0.0 good"), 0o755); err != nil { // #nosec G306 -- the test installs a program, which has to be executable (CWE-276)
		t.Fatal(err)
	}
	if err := os.MkdirAll(m.layout.Inbox(), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if m.stop != nil {
			m.stop()
		}
	})
	return m
}

func (m *machine) read(path string) []string {
	raw, err := os.ReadFile(path) // #nosec G304 -- the test reads a file of its own temporary folder (CWE-22)
	if err != nil {
		m.t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

func (m *machine) stage(version, behavior string) {
	m.t.Helper()
	body := []byte(version + " " + behavior)
	if err := os.WriteFile(m.layout.Staged(), body, 0o600); err != nil {
		m.t.Fatal(err)
	}
	sig, err := fleet.SignArtifact(fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: crypto.SHA256Hex(body)}, version, m.keyPEM)
	if err != nil {
		m.t.Fatal(err)
	}
	if err := m.layout.Submit(Request{CampaignID: "c1", Round: 2, Version: version, Signature: sig, ControlPlane: "cp:9443"}); err != nil {
		m.t.Fatal(err)
	}
}

// restart runs whatever is at the program path, as a service manager would.
func (m *machine) restart(context.Context) error {
	if m.stop != nil {
		m.stop()
	}
	m.restarts++
	build := m.read(m.binary)
	done := make(chan struct{})
	finished := make(chan struct{})
	m.stop = func() { close(done); <-finished; m.stop = nil }
	go func() {
		defer close(finished)
		pid := m.restarts * 1000
		for {
			switch build[1] {
			case "crashes":
				pid++
				_ = m.layout.RecordHeartbeat(build[0], pid, time.Second/100, time.Now())
			case "good":
				_ = m.layout.RecordHeartbeat(build[0], pid, time.Second/100, time.Now())
			case "once":
				_ = m.layout.RecordHeartbeat(build[0], pid, time.Second/100, time.Now())
				return
			}
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return nil
}

func (m *machine) guard() *Guard {
	return &Guard{
		Layout: m.layout, Binary: m.binary, Consent: m.consent, Restart: m.restart,
		Version:   func(_ context.Context, path string) (string, error) { return m.read(path)[0], nil },
		Reachable: func(context.Context, string) bool { return true },
		Window:    300 * time.Millisecond, Settle: 60 * time.Millisecond, Poll: 5 * time.Millisecond, OutageWindow: 2 * time.Second,
	}
}

// patientGuard is for a build that has to stay. The wait ends as soon as the build has settled,
// so a long window costs nothing and a busy machine cannot make a good build look bad.
func (m *machine) patientGuard() *Guard {
	g := m.guard()
	g.Window, g.OutageWindow = 15*time.Second, 18*time.Second
	return g
}

func (m *machine) run(g *Guard) {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(m.t.Context(), 20*time.Second)
	defer cancel()
	if err := g.Run(ctx); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) expect(version, status string) {
	m.t.Helper()
	if got := m.read(m.binary)[0]; got != version {
		m.t.Fatalf("installed build = %s, want %s", got, version)
	}
	r, ok := m.layout.LatestResult()
	if !ok || r.Status != status || r.CampaignID != "c1" || r.Round != 2 {
		m.t.Fatalf("result = %+v (found %v), want status %s", r, ok, status)
	}
	for _, left := range []string{m.layout.journalFile(), m.layout.RequestFile(), m.layout.GuardCopy(), m.layout.Staged(),
		m.guard().runnableGuardCopy()} {
		if _, err := os.Stat(left); err == nil {
			m.t.Fatalf("%s was left behind", left)
		}
	}
}

func TestHealthyBuildStaysAndUnhealthyBuildsAreTakenBack(t *testing.T) {
	for behavior, want := range map[string]string{
		"good": ResultUpgraded, "crashes": ResultRolledBack, "mute": ResultRolledBack, "once": ResultRolledBack,
	} {
		t.Run(behavior, func(t *testing.T) {
			m := newMachine(t)
			m.stage("v1.1.0", behavior)
			version, guard := "v1.0.0", m.guard()
			if want == ResultUpgraded {
				version, guard = "v1.1.0", m.patientGuard()
			}
			m.run(guard)
			m.expect(version, want)
		})
	}
}

func TestOutageOfTheControlPlaneDoesNotCondemnABuild(t *testing.T) {
	m := newMachine(t)
	m.stage("v1.1.0", "mute")
	g := m.guard()
	asked := 0
	g.Reachable = func(context.Context, string) bool {
		asked++
		if asked == 3 { // the control plane returns, and the build connects
			m.beat("v1.1.0", 1, 0)
		}
		return false
	}
	m.run(g)
	m.expect("v1.1.0", ResultUpgraded)

	// An outage that outlasts the bound ends with the previous build.
	m = newMachine(t)
	m.stage("v1.1.0", "mute")
	g = m.guard()
	g.OutageWindow = 500 * time.Millisecond
	g.Reachable = func(context.Context, string) bool { return false }
	m.run(g)
	m.expect("v1.0.0", ResultRolledBack)
}

// The state folder may lie where no program may run. While an upgrade is
// unsettled, the previous build is also beside the installed program.
func TestPreviousBuildStaysRunnableBesideTheAgent(t *testing.T) {
	m := newMachine(t)
	m.stage("v1.1.0", "good")
	g := m.guard()
	looked := false
	g.cut = func(at string) {
		if at == phaseWatching {
			looked = true
			if got := m.read(g.runnableGuardCopy())[0]; got != "v1.0.0" {
				t.Errorf("the copy beside the agent is %s", got)
			}
		}
	}
	var heard []string
	g.Notify = func(n Notice) { heard = append(heard, n.Status+" "+n.From+" "+n.To) }
	m.run(g)
	m.expect("v1.1.0", ResultUpgraded)
	if !looked || strings.Join(heard, "; ") != "begun v1.0.0 v1.1.0; upgraded v1.0.0 v1.1.0" {
		t.Fatalf("looked %v, heard %v", looked, heard)
	}
}

type powerCut struct{}

// A power cut after any step leaves a machine that the next start of the guard
// brings to a working agent: the new build when it is healthy, else the old one.
func TestPowerCutAtEveryStep(t *testing.T) {
	steps := []string{phasePreparing, phaseInstalling, "swapped", phaseWatching, phaseRollingBack, "restored"}
	for _, step := range steps {
		for _, behavior := range []string{"good", "mute"} {
			if behavior == "good" && (step == phaseRollingBack || step == "restored") {
				continue
			}
			t.Run(step+"/"+behavior, func(t *testing.T) {
				m := newMachine(t)
				m.stage("v1.1.0", behavior)
				g := m.guard()
				cut := false
				var request []byte
				g.cut = func(at string) {
					if at == step && !cut {
						cut = true
						request, _ = os.ReadFile(m.layout.RequestFile())
						panic(powerCut{})
					}
				}
				func() {
					defer func() {
						if r := recover(); r != nil {
							if _, ok := r.(powerCut); !ok {
								panic(r)
							}
						}
					}()
					_ = g.Run(t.Context())
				}()
				if !cut {
					t.Fatalf("step %s never happened", step)
				}
				// The deferred cleanup of begin ran here and would not on a real
				// cut, so put the request back as a reboot would find it.
				if err := os.WriteFile(m.layout.RequestFile(), request, 0o600); err != nil {
					t.Fatal(err)
				}
				m.run(m.guard())
				want, version := ResultUpgraded, "v1.1.0"
				if behavior == "mute" {
					want, version = ResultRolledBack, "v1.0.0"
				}
				m.expect(version, want)
			})
		}
	}
}

func TestRepeatedRestartsUnderANewBuildEndWithThePreviousOne(t *testing.T) {
	m := newMachine(t)
	m.stage("v1.1.0", "mute")
	g := m.guard()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = g.Run(ctx) // stops while watching
	for range maxStarts {
		g = m.guard()
		g.Window = time.Hour
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		_ = g.Run(ctx)
		cancel()
	}
	m.expect("v1.0.0", ResultRolledBack)
}

func TestGuardRefusesWhatItMustNotInstall(t *testing.T) {
	cases := map[string]func(m *machine){
		"no consent": func(m *machine) { m.stage("v1.1.0", "good"); m.consent.Allow = false },
		"altered build": func(m *machine) {
			m.stage("v1.1.0", "good")
			if err := os.WriteFile(m.layout.Staged(), []byte("v1.1.0 evil"), 0o600); err != nil {
				m.t.Fatal(err)
			}
		},
		"another publisher": func(m *machine) {
			other, _, err := crypto.GenerateEd25519KeyPEM()
			if err != nil {
				m.t.Fatal(err)
			}
			m.keyPEM = other
			m.stage("v1.1.0", "good")
		},
		"older build this machine never ran": func(m *machine) { m.stage("v0.9.0", "good") },
		"link instead of a build": func(m *machine) {
			m.stage("v1.1.0", "good")
			_ = os.Remove(m.layout.Staged())
			if err := os.Symlink(m.binary, m.layout.Staged()); err != nil {
				m.t.Skip("no symbolic links here")
			}
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			prepare(m)
			m.run(m.guard())
			m.expect("v1.0.0", ResultRefused)
			if m.restarts != 0 {
				t.Fatal("a refused build restarted the agent")
			}
		})
	}
}

func TestGoingBackToABuildThatRanHereIsAllowed(t *testing.T) {
	m := newMachine(t)
	m.stage("v1.1.0", "good")
	m.run(m.patientGuard())
	m.expect("v1.1.0", ResultUpgraded)
	m.stage("v1.0.0", "good")
	m.run(m.patientGuard())
	m.expect("v1.0.0", ResultUpgraded)
}

func TestConsentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.conf")
	if c, err := ReadConsent(path); err != nil || c.Allow {
		t.Fatalf("no file: %+v, %v; want no consent", c, err)
	}
	if err := (Consent{Allow: true, PublisherKeyFile: "/k.pem"}).Write(path); err != nil {
		t.Fatal(err)
	}
	if c, err := ReadConsent(path); err != nil || !c.Allow || c.PublisherKeyFile != "/k.pem" {
		t.Fatalf("read back %+v, %v", c, err)
	}
	// The form a Windows Installer writes.
	if err := os.WriteFile(path, []byte("[upgrade]\r\nallow=yes\r\n"), 0o644); err != nil { // #nosec G306 -- the test writes the owner's consent file as the setup does (CWE-276)
		t.Fatal(err)
	}
	if c, err := ReadConsent(path); err != nil || !c.Allow {
		t.Fatalf("installer form %+v, %v", c, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- the test loosens the file on purpose, to see it refused (CWE-276)
			t.Fatal(err)
		}
		if _, err := ReadConsent(path); err == nil {
			t.Fatal("a consent file that anybody can write was used")
		}
	}
}

// stageAs signs a build for one version that calls itself another.
func (m *machine) stageAs(version, says, behavior string) {
	m.t.Helper()
	body := []byte(says + " " + behavior)
	if err := os.WriteFile(m.layout.Staged(), body, 0o600); err != nil {
		m.t.Fatal(err)
	}
	sig, err := fleet.SignArtifact(fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: crypto.SHA256Hex(body)}, version, m.keyPEM)
	if err != nil {
		m.t.Fatal(err)
	}
	if err := m.layout.Submit(Request{CampaignID: "c1", Round: 2, Version: version, Previous: "v1.0.0", Signature: sig}); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) install(content string) {
	m.t.Helper()
	if err := os.WriteFile(m.binary, []byte(content), 0o755); err != nil { // #nosec G306 -- the test installs a program, which has to be executable (CWE-276)
		m.t.Fatal(err)
	}
}

// The signed build is run once before it replaces anything, from beside the
// installed program.
func TestGuardRefusesABuildThatIsNotWhatItIsSignedAs(t *testing.T) {
	for name, c := range map[string]struct{ says, behavior, reason string }{
		"another release": {"v1.0.9", "good", "calls itself v1.0.9, not v1.1.0"},
		"does not start":  {"v1.1.0", "unstartable", "does not start on this machine"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.stageAs("v1.1.0", c.says, c.behavior)
			g := m.guard()
			g.Version = func(_ context.Context, path string) (string, error) {
				if filepath.Dir(path) != filepath.Dir(m.binary) {
					t.Errorf("asked %s, which is not beside the installed program", path)
				}
				words := m.read(path)
				if words[1] == "unstartable" {
					return "", errors.New("exec format error")
				}
				return words[0], nil
			}
			m.run(g)
			m.expect("v1.0.0", ResultRefused)
			r, _ := m.layout.LatestResult()
			if !strings.Contains(r.Reason, c.reason) || m.restarts != 0 {
				t.Fatalf("reason %q after %d restarts", r.Reason, m.restarts)
			}
			if left, err := os.ReadDir(filepath.Dir(m.binary)); err != nil || len(left) != 3 {
				t.Fatalf("the program's folder holds %v (%v)", left, err)
			}
		})
	}
}

func TestGuardLeavesAReleaseThatSomebodyElseInstalled(t *testing.T) {
	// Newer than the whole rollout before the guard started.
	m := newMachine(t)
	m.stageAs("v1.1.0", "v1.1.0", "good")
	m.install("v1.3.0 good")
	m.run(m.guard())
	m.expect("v1.3.0", ResultSuperseded)

	// A package upgrade while the guard watches the new build, and one while
	// the machine was off in the middle of an upgrade.
	for _, behavior := range []string{"mute", "good"} {
		m = newMachine(t)
		m.stage("v1.1.0", behavior)
		g := m.guard()
		g.Settle = 200 * time.Millisecond
		g.cut = func(at string) {
			if at == phaseWatching {
				m.install("v1.2.0 good")
			}
		}
		m.run(g)
		m.expect("v1.2.0", ResultSuperseded)
	}
}

func TestPublisherKeyFileMustBeTheAdministratorsAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the access list is checked on Windows")
	}
	m := newMachine(t)
	path := m.consent.PublisherKeyFile
	if _, err := m.consent.Keys(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o664); err != nil { // #nosec G302 -- the test loosens the file on purpose, to see it refused (CWE-276)
		t.Fatal(err)
	}
	if _, err := m.consent.Keys(); err == nil || !strings.Contains(err.Error(), "chmod 0644 "+path) {
		t.Fatalf("a key that a group may write was taken: %v", err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Skip("no symbolic links here")
	}
	if _, err := (Consent{Allow: true, PublisherKeyFile: link}).Keys(); err == nil {
		t.Fatal("a link stood in for the key file")
	}
}

// beat keeps writing heartbeats of one process until the test ends. Once a
// health note is there, its wall clock has stepped by step.
func (m *machine) beat(version string, pid int, step time.Duration) {
	m.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			at := time.Now()
			if _, err := os.Stat(m.layout.healthFile()); err == nil {
				at = at.Add(step)
			}
			_ = m.layout.RecordHeartbeat(version, pid, time.Second/100, at)
			time.Sleep(7 * time.Millisecond)
		}
	}()
}

// What a machine may hold from before must not condemn a good build.
func TestGoodBuildStaysWhateverTheMachineHolds(t *testing.T) {
	// A build whose clock steps back while it is watched: only its own beats.
	clock := newMachine(t)
	clock.stage("v1.1.0", "mute")
	clock.beat("v1.1.0", 77, -time.Hour)
	clock.run(clock.patientGuard())
	clock.expect("v1.1.0", ResultUpgraded)

	for name, leftover := range map[string]func(m *machine){
		"a second agent of the old release writes into the same folder": func(m *machine) { m.beat("v1.0.0", 4242, 0) },
		"a second agent of the new release does":                        func(m *machine) { m.beat("v1.1.0", 4343, 0) },
		"an old health note": func(m *machine) {
			_ = m.layout.RecordHeartbeat("v1.1.0", 9, 0, time.Now().Add(-time.Hour))
		},
		"an old result": func(m *machine) {
			g := m.guard()
			if err := g.report(Result{Status: ResultRolledBack}, Request{CampaignID: "old", Version: "v1.1.0"}); err != nil {
				m.t.Fatal(err)
			}
		},
		"an old history": func(m *machine) {
			if err := os.MkdirAll(m.layout.State(), 0o700); err != nil {
				m.t.Fatal(err)
			}
			if err := os.WriteFile(m.layout.historyFile(), []byte("not json"), 0o600); err != nil {
				m.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.stage("v1.1.0", "good")
			leftover(m)
			m.run(m.patientGuard())
			m.expect("v1.1.0", ResultUpgraded)
		})
	}
}

// A journal that a failed or switched-off setup left behind must not put its
// old build over a program installed since, and the waiting order is taken
// next.
func TestAnOldJournalLeavesALaterInstallationAlone(t *testing.T) {
	m := newMachine(t)
	m.stage("v1.1.0", "mute")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.guard().Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupt the first watch: %v", err)
	}
	m.stop()
	m.install("v1.2.0 good") // a fresh package
	m.stage("v1.3.0", "good")
	g := m.patientGuard()
	var started []string
	g.Restart = func(ctx context.Context) error {
		version := m.read(m.binary)[0]
		started = append(started, version)
		// The package cannot send heartbeats for v1.1.0. Close that watch
		// before starting it, even when the watch window is long.
		if version == "v1.2.0" {
			r, ok := m.layout.LatestResult()
			if !ok || r.Status != ResultSuperseded || r.Version != "v1.1.0" {
				t.Fatalf("restarted the new package under the old watch: %+v", r)
			}
		}
		return m.restart(ctx)
	}
	m.run(g)
	m.expect("v1.3.0", ResultUpgraded)
	if got := strings.Join(started, " "); got != "v1.2.0 v1.3.0" {
		t.Fatalf("started %q, want the replacement once and then the waiting upgrade", got)
	}
}
