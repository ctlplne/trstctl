// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/supportbundle"
)

// setupLinkOf runs the real `trstctl setup-link` beside the running service.
func (l *bareBinaryLab) setupLinkOf(t *testing.T) (string, error) {
	t.Helper()
	cmd, out := l.command("setup-link")
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, out
	err := cmd.Run()
	return stdout.String(), err
}

func TestFirstRunOfTheRealBinariesIssuesALinkAndSetupLinkPrintsIt(t *testing.T) {
	bin := buildBareBinaries(t)
	lab := newBareBinaryLab(t, bin)

	first := lab.start()
	first.waitServing(t)
	// The worker runs beside serving; wait for the link file the service wrote.
	linkPath := filepath.Join(lab.workdir, "data", "setup", "first-admin-link.txt")
	waitForPath(t, linkPath)

	link1, err := lab.setupLinkOf(t)
	if err != nil {
		t.Fatalf("setup-link while the service runs: %v", err)
	}
	prefix := "https://" + lab.addr + "/setup#code="
	if !strings.HasPrefix(link1, prefix) {
		t.Fatalf("setup-link output = %q, want it to start with %q", link1, prefix)
	}
	code1, _, _ := strings.Cut(strings.TrimPrefix(link1, prefix), "\n")
	if strings.Contains(first.out.String(), code1) || strings.Contains(first.out.String(), "#code=") {
		t.Fatalf("the service output carries the setup secret:\n%s", first.out.String())
	}
	if !strings.Contains(first.out.String(), linkPath) && !strings.Contains(first.out.String(), "first-admin-link.txt") {
		t.Fatalf("the log does not name the link file:\n%s", first.out.String())
	}
	if info, err := os.Stat(linkPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("link file: %v %v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(linkPath)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("link directory: %v %v", info, err)
	}
	status, err := exec.Command("curl", "-fsS", "--cacert", filepath.Join(lab.workdir, "data", "tls", "internal-server.crt"), // #nosec G204 -- fixed curl arguments against the lab's own loopback server (CWE-78)
		"https://"+lab.addr+"/setup/status").Output()
	if err != nil || strings.TrimSpace(string(status)) != `{"state":"unclaimed"}` {
		t.Fatalf("status = %q %v", status, err)
	}

	// A support bundle made beside the service, with the service's own output as
	// its log, carries no part of the secret.
	logFile := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(logFile, []byte(first.out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := supportbundle.Create(context.Background(), supportbundle.Options{
		Getenv: func(k string) string {
			for _, e := range lab.env {
				if name, v, ok := strings.Cut(e, "="); ok && name == k {
					return v
				}
			}
			return ""
		}, Output: filepath.Join(t.TempDir(), "bundle.tar.gz"), LogFile: logFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertArchiveLacks(t, bundle, code1, strings.ReplaceAll(code1, "-", ""))
	first.stop(t)

	// A restart while unclaimed issues a new link; the old one is gone.
	second := lab.start()
	second.waitServing(t)
	waitForPathChange(t, linkPath, link1)
	link2, err := lab.setupLinkOf(t)
	if err != nil || link2 == link1 || !strings.HasPrefix(link2, prefix) {
		t.Fatalf("restart link = %q (%v), want a new one", link2, err)
	}
	second.stop(t)
}
