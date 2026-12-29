// SPDX-License-Identifier: BUSL-1.1

//go:build windows && trstctl_iis_lab

package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// This test owns exactly one loopback HTTP.sys binding on a disposable hosted
// runner. It never changes an IIS site, root store or Windows service.
func TestNativeIISCertificateBinding(t *testing.T) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("TRSTCTL_IIS_LAB") != "1" {
		t.Fatal("only run the IIS certificate fixture on a disposable GitHub-hosted Windows runner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	temp := t.TempDir()
	stage := filepath.ToSlash(filepath.Join(temp, "import"))
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	pow := filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")
	netsh := filepath.Join(sys, "netsh.exe")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	// Inspect all bindings and refuse a collision even if the binding currently
	// has no process listening. Only the isolated hosted fixture may write here.
	command := func(program string, args ...string) (string, error) {
		c, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		out, err := exec.CommandContext(c, program, args...).CombinedOutput() // #nosec G204 -- fixed Windows tools and test-owned identifiers
		return strings.ToUpper(string(out)), err
	}
	if out, err := command(netsh, "http", "show", "sslcert"); err != nil || strings.Contains(out, addr) {
		t.Fatalf("could not establish an unused binding: %v", err)
	}
	profilePath := filepath.Join(temp, "profile.json")
	data, err := json.Marshal(map[string]any{"allowed_roots": []string{stage}, "iis_bindings": []map[string]string{{"binding": addr, "import_dir": stage, "powershell": pow, "netsh": netsh}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profilePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	profile, err := relay.LoadHostProfile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(map[string]string{"profile": "iis", "binding": addr, "import_dir": stage})
	if err != nil {
		t.Fatal(err)
	}
	intent := relay.DeployIntent{Connector: "iis", Target: "loopback", TargetConfig: spec}
	var pairs []relay.Material
	var thumbs []string
	for range 2 {
		cert, key, _ := hostServerCredential(t, "localhost")
		thumb, err := certinfo.Thumbprint(cert)
		if err != nil {
			t.Fatal(err)
		}
		store := "Cert:\\LocalMachine\\MY\\" + thumb
		ps := func(script string) error {
			_, err := command(pow, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
			return err
		}
		if err = ps("if (Test-Path -LiteralPath '" + store + "') { throw 'unexpected preexisting certificate' }"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := ps("if (Test-Path -LiteralPath '" + store + "') { Remove-Item -Path '" + store + "' -DeleteKey -Force }"); err != nil {
				t.Errorf("remove generated certificate: %v", err)
			}
		})
		pairs = append(pairs, relay.Material{"credential.cert_pem": cert, "credential.key_pem": key})
		thumbs = append(thumbs, thumb)
	}
	binding := func() (string, error) { return command(netsh, "http", "show", "sslcert", "ipport="+addr) }
	t.Cleanup(func() {
		out, err := binding()
		if err != nil || !strings.Contains(out, addr) || (!strings.Contains(out, thumbs[0]) && !strings.Contains(out, thumbs[1])) {
			t.Error("cannot verify ownership of the test binding, leaving it on the disposable runner")
			return
		}
		if _, err := command(netsh, "http", "delete", "sslcert", "ipport="+addr); err != nil {
			t.Errorf("remove test binding: %v", err)
		}
	})
	// A failed import can leave staging material even before a binding
	// exists. Check before the test's temporary directory is removed.
	checkStaging := func() error {
		files, err := os.ReadDir(stage)
		if err != nil {
			return err
		}
		for _, f := range files {
			if stat, err := f.Info(); err != nil || !stat.Mode().IsRegular() || stat.Size() != 0 {
				return fmt.Errorf("unexpected staging entry or sensitive material left after IIS operation")
			}
		}
		return nil
	}
	t.Cleanup(func() {
		if err := checkStaging(); err != nil {
			t.Error(err)
		}
	})
	for n, index := range []int{0, 1, 0} {
		cert := pairs[index]["credential.cert_pem"]
		der, err := certinfo.LeafDER(cert)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(cert)
		if err != nil {
			t.Fatal(err)
		}
		intent.Fingerprint = info.SHA256Fingerprint
		if n == 1 {
			// Fail the second staging write on this runner before attempting
			// a real renewal. No change to the host grant or the old binding.
			blocker := filepath.Join(stage, intent.Fingerprint+".pw")
			if err := os.Mkdir(blocker, 0700); err != nil {
				t.Fatal(err)
			}
			owned, err := os.Lstat(blocker)
			if err != nil || !owned.IsDir() {
				t.Fatal("could not establish the test staging obstacle")
			}
			_, refused := relay.ExecuteOnHost(ctx, profile, intent, pairs[index])
			if current, err := os.Lstat(blocker); err != nil || !os.SameFile(owned, current) {
				t.Fatal("unexpected change to the test staging obstacle")
			}
			if err := os.Remove(blocker); err != nil {
				t.Fatal(err)
			}
			if refused == nil || !strings.Contains(refused.Error(), "stage PFX password") || !strings.Contains(refused.Error(), "clear staged password") {
				t.Fatal("expected both the password staging refusal and the failed cleanup")
			}
			if err := checkStaging(); err != nil {
				t.Fatal(err)
			}
			if out, err := binding(); err != nil || !strings.Contains(out, addr) || !strings.Contains(out, thumbs[0]) {
				t.Fatalf("prior binding lost after failed renewal: %v", err)
			}
			prior, err := certinfo.LeafDER(pairs[0]["credential.cert_pem"])
			if err != nil {
				t.Fatal(err)
			}
			peer, err := tlsprobe.Probe(ctx, addr, tlsprobe.WithServerName("localhost"), tlsprobe.WithTimeout(3*time.Second))
			if err != nil || len(peer.PeerCertificates) == 0 || !bytes.Equal(peer.PeerCertificates[0], prior) {
				t.Fatalf("prior leaf no longer served after failed renewal: %v", err)
			}
			t.Log("IIS_HTTP_SYS_REJECTED_RENEWAL_KEPT_PRIOR")
		}
		if _, err := relay.ExecuteOnHost(ctx, profile, intent, pairs[index]); err != nil {
			t.Fatalf("change %d: %v", n, err)
		}
		out, err := binding()
		if err != nil || !strings.Contains(out, thumbs[index]) {
			t.Fatalf("unexpected HTTP.sys binding at change %d: %v", n, err)
		}
		if n == 0 {
			// Keep a single HTTP.sys listener running through both replacements.
			script := fmt.Sprintf("$ErrorActionPreference='Stop'; $h=New-Object Net.HttpListener; $h.Prefixes.Add('https://%s/'); try { $h.Start(); [Console]::ReadLine() | Out-Null } finally { $h.Close() }", addr)
			proc := exec.CommandContext(ctx, pow, "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204 -- host-only test listener with a loopback address from net.Listen
			input, err := proc.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			proc.Stderr = os.Stderr
			if err := proc.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = input.Close()
				if err := proc.Wait(); err != nil {
					t.Errorf("listener: %v", err)
				}
			}()
		}
		until := time.Now().Add(15 * time.Second)
		for {
			peer, probeErr := tlsprobe.Probe(ctx, addr, tlsprobe.WithServerName("localhost"), tlsprobe.WithTimeout(3*time.Second))
			if probeErr == nil && len(peer.PeerCertificates) > 0 && bytes.Equal(peer.PeerCertificates[0], der) {
				break
			}
			if time.Now().After(until) || ctx.Err() != nil {
				t.Fatalf("change %d did not serve the expected leaf: %v", n, probeErr)
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err := checkStaging(); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("IIS_HTTP_SYS_RENEWAL_OK")
}
