// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests build and launch the real trstctl and trstctl-signer binaries,
// side by side as shipped, with bundled PostgreSQL and the embedded event store.
// They are the proof that first boot of the single binary needs no manual signer
// trust step, and that every refusal the manual step relies on still holds.

type autoTrustLabOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *autoTrustLabOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *autoTrustLabOutput) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type bareBinaryLab struct {
	t       *testing.T
	bin     string
	workdir string
	env     []string
	addr    string
}

func newBareBinaryLab(t *testing.T, bin string, extraEnv ...string) *bareBinaryLab {
	t.Helper()
	lab := &bareBinaryLab{t: t, bin: bin, workdir: t.TempDir()}
	lab.env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.TempDir(), "LANG=en_US.UTF-8",
		"TRSTCTL_SERVER_ADDR=127.0.0.1:0",
	}
	if runtime.GOOS != "linux" {
		lab.env = append(lab.env, "TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true")
	}
	lab.env = append(lab.env, extraEnv...)
	return lab
}

type labProcess struct {
	cmd  *exec.Cmd
	out  *autoTrustLabOutput
	done chan error
}

func (l *bareBinaryLab) command(args ...string) (*exec.Cmd, *autoTrustLabOutput) {
	cmd := exec.Command(filepath.Join(l.bin, "trstctl"), args...) // #nosec G204 -- test launches the binary it just built (CWE-78)
	cmd.Dir = l.workdir
	cmd.Env = l.env
	out := &autoTrustLabOutput{}
	cmd.Stdout, cmd.Stderr = out, out
	return cmd, out
}

func (l *bareBinaryLab) start() *labProcess {
	l.t.Helper()
	cmd, out := l.command()
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	p := &labProcess{cmd: cmd, out: out, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	l.t.Cleanup(func() { _ = cmd.Process.Kill() })
	return p
}

// waitServing returns once the process prints that it serves, or fails if it exits first.
func (p *labProcess) waitServing(t *testing.T) string {
	t.Helper()
	deadline := time.After(4 * time.Minute)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-p.done:
			t.Fatalf("control plane exited before serving: %v\n%s", err, p.out.String())
		case <-deadline:
			_ = p.cmd.Process.Kill()
			t.Fatalf("control plane did not reach serving in time\n%s", p.out.String())
		case <-tick.C:
			output := p.out.String()
			if strings.Contains(output, "serving the control plane") {
				for line := range strings.SplitSeq(output, "\n") {
					var record struct{ Msg, Addr string }
					if json.Unmarshal([]byte(line), &record) == nil && record.Msg == "control plane listener bound" {
						return record.Addr
					}
				}
				t.Fatal("serving process did not report its bound HTTP address")
			}
		}
	}
}

func (p *labProcess) stop(t *testing.T) {
	t.Helper()
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(90 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatalf("control plane did not stop on SIGTERM\n%s", p.out.String())
	}
}

// waitExit returns the output of a process that must stop on its own, and its error.
func (p *labProcess) waitExit(t *testing.T) (string, error) {
	t.Helper()
	select {
	case err := <-p.done:
		return p.out.String(), err
	case <-time.After(4 * time.Minute):
		_ = p.cmd.Process.Kill()
		t.Fatalf("control plane neither served nor stopped\n%s", p.out.String())
		return "", nil
	}
}

func buildBareBinaries(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and launches the real trstctl and trstctl-signer binaries with bundled PostgreSQL")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is required to read the served audit log")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	for _, name := range []string{"trstctl", "trstctl-signer"} {
		build := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(bin, name), "./cmd/"+name) // #nosec G204 -- fixed repository targets (CWE-78)
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	return bin
}

func (l *bareBinaryLab) trustFile() string {
	return filepath.Join(l.workdir, "data", "signer", "keys", "agid-reach-verdict-keys", "agentid-reach-verdict.der")
}

func (l *bareBinaryLab) controlPlaneDir() string {
	return filepath.Join(l.workdir, "data", "signer", "keys", "agid-control-plane")
}

// autoProvisionedEvents asks the running control plane for the tenant's
// signer.trust.auto_provisioned audit events.
func (l *bareBinaryLab) autoProvisionedEvents(t *testing.T, token string) []map[string]any {
	t.Helper()
	out, err := exec.Command("curl", "-fsS", "--cacert", filepath.Join(l.workdir, "data", "tls", "internal-server.crt"), // #nosec G204 -- fixed curl arguments against the lab's own loopback server (CWE-78)
		"-H", "Authorization: Bearer "+token,
		"https://"+l.addr+"/api/v1/audit/events?type=signer.trust.auto_provisioned&limit=100").Output()
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	var body struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode audit log: %v\n%s", err, out)
	}
	return body.Events
}

func TestAutoTrustFirstBootOfTheRealBinariesNeedsNoManualStep(t *testing.T) {
	bin := buildBareBinaries(t)
	// This test counts events per tenant, so the default organization of first run stays out of it.
	lab := newBareBinaryLab(t, bin, "TRSTCTL_SETUP_FIRST_RUN=off")
	const tenant = "11111111-1111-4111-8111-111111111111"

	// First boot: no operator step, the control plane reaches serving, and the
	// SIGNER BINARY wrote the trust (the file is the signer's own).
	first := lab.start()
	first.waitServing(t)
	if !strings.Contains(first.out.String(), "signer trust provisioned automatically") {
		t.Fatalf("first boot did not report the automatic trust step\n%s", first.out.String())
	}
	first.stop(t)
	trustBefore, err := os.ReadFile(lab.trustFile())
	if err != nil || len(trustBefore) == 0 {
		t.Fatalf("the signer holds no trust after first boot: %v", err)
	}
	receiptRaw, err := os.ReadFile(filepath.Join(lab.controlPlaneDir(), "reachability-trust-auto-provisioned.json"))
	if err != nil {
		t.Fatalf("no receipt: %v", err)
	}
	var receipt struct {
		Fingerprint string   `json:"fingerprint"`
		Recorded    []string `json:"recorded_tenants"`
	}
	if err := json.Unmarshal(receiptRaw, &receipt); err != nil || receipt.Fingerprint == "" || len(receipt.Recorded) != 0 {
		t.Fatalf("receipt after a tenant-less first boot = %s (%v)", receiptRaw, err)
	}

	// The first tenant's token is created with the service stopped, as documented.
	create, createOut := lab.command("token", "create", "--tenant", tenant, "--subject", "first-operator", "--scopes", "*")
	var tokenOut bytes.Buffer
	create.Stdout = &tokenOut
	create.Stderr = createOut
	if err := create.Run(); err != nil {
		t.Fatalf("token create: %v\n%s", err, createOut.String())
	}
	token := strings.TrimSpace(tokenOut.String())

	// Second start: trust exists and matches, so nothing is provisioned again; the
	// audit event for the now-existing tenant is recorded once.
	second := lab.start()
	lab.addr = second.waitServing(t)
	if strings.Contains(second.out.String(), "signer trust provisioned automatically") {
		t.Fatalf("second start provisioned trust again\n%s", second.out.String())
	}
	events := lab.autoProvisionedEvents(t, token)
	if len(events) != 1 {
		t.Fatalf("audit events after the second start = %d, want 1: %v", len(events), events)
	}
	data, _ := events[0]["data"].(map[string]any)
	if events[0]["tenant_id"] != tenant || data["fingerprint"] != receipt.Fingerprint || data["key_id"] != "agentid-reach-verdict" || data["mode"] != "child" {
		t.Fatalf("event = %v", events[0])
	}
	if strings.Contains(fmt.Sprint(events[0]), "BEGIN") {
		t.Fatalf("event carries key material: %v", events[0])
	}
	second.stop(t)

	// Third start: a no-op, no second event.
	third := lab.start()
	lab.addr = third.waitServing(t)
	if got := len(lab.autoProvisionedEvents(t, token)); got != 1 {
		t.Fatalf("audit events after the third start = %d, want 1", got)
	}
	third.stop(t)

	// A changed control-plane key (here: its custody replaced) meets trust the
	// signer already holds. It must fail closed, saying to put the old key back, and
	// must not re-provision or touch the signer's trust.
	if err := os.RemoveAll(lab.controlPlaneDir()); err != nil {
		t.Fatal(err)
	}
	changed := lab.start()
	output, err := changed.waitExit(t)
	if err == nil {
		t.Fatalf("a changed verdict key was accepted\n%s", output)
	}
	for _, want := range []string{"bound to another authority", "put it back from the full backup that holds it", "or from a replica that runs"} {
		if !strings.Contains(output, want) {
			t.Fatalf("refusal does not say %q\n%s", want, output)
		}
	}
	if trustAfter, _ := os.ReadFile(lab.trustFile()); !bytes.Equal(trustAfter, trustBefore) {
		t.Fatal("the signer's trust changed")
	}
	if _, err := os.Stat(filepath.Join(lab.controlPlaneDir(), "reachability-trust-auto-provisioned.json")); err == nil {
		t.Fatal("a refused key left a trust receipt")
	}
}

func TestAutoTrustOffKeepsTheManualStep(t *testing.T) {
	bin := buildBareBinaries(t)
	lab := newBareBinaryLab(t, bin, "TRSTCTL_SIGNER_AUTO_TRUST=off")
	process := lab.start()
	output, err := process.waitExit(t)
	if err == nil {
		t.Fatalf("signer.auto_trust=off served without the manual step\n%s", output)
	}
	for _, want := range []string{"must be provisioned locally by the signer operator", "--agid-provision-trust", "reachability-verdict-v1.pub"} {
		if !strings.Contains(output, want) {
			t.Fatalf("stop message does not say %q\n%s", want, output)
		}
	}
	if _, err := os.Stat(lab.trustFile()); err == nil {
		t.Fatal("trust was provisioned with signer.auto_trust=off")
	}
}
