// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

// What an agent installed for a real NGINX is noticed when it is deleted,
// moved, replaced or opened up, and the same delivery puts it back.
func TestInstalledFilesThatChangeAreReportedAndPutBack(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("needs an nginx program")
	}
	nginx, err = filepath.EvalSymlinks(nginx)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Darwin inherits the parent group. Give only this owned fixture a group
	// this process can restore before creating the initial service files.
	if err := os.Chown(root, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if owner := rootInfo.Sys().(*syscall.Stat_t); int(owner.Uid) != os.Geteuid() || int(owner.Gid) != os.Getegid() {
		t.Fatal("fixture directory does not have its permitted owner/group")
	}
	at := func(n string) string { return filepath.Join(root, n) }
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	config := "pid " + at("nginx.pid") + ";\nerror_log " + at("error.log") + ";\nevents {}\nhttp {\n  access_log off;\n" +
		"  client_body_temp_path " + at("body") + ";\n  proxy_temp_path " + at("proxy") + ";\n  fastcgi_temp_path " + at("fcgi") + ";\n" +
		"  uwsgi_temp_path " + at("uwsgi") + ";\n  scgi_temp_path " + at("scgi") + ";\n" +
		"  server { listen " + address + " ssl; ssl_certificate " + at("tls.crt") + "; ssl_certificate_key " + at("tls.key") + "; }\n}\n"
	if err := os.WriteFile(at("nginx.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, chainPEM, fingerprint := hostServerCredentialWithChain(t, "shop.example.test")
	foreignCert, foreignKey, _, _ := hostServerCredentialWithChain(t, "foreign.example.test")
	writeManaged(t, at("tls.crt"), foreignCert)
	writeManaged(t, at("tls.key"), foreignKey)
	run := func(args ...string) ([]byte, error) {
		return exec.Command(nginx, append([]string{"-c", at("nginx.conf"), "-p", root}, args...)...).CombinedOutput() // #nosec G204 -- fixed test program and paths (CWE-78)
	}
	if out, err := run(); err != nil {
		t.Fatalf("start nginx: %v: %s", err, out)
	}
	// "nginx -s stop" reads the configuration and with it the files this test
	// removes, so the server is signalled through its process ID.
	t.Cleanup(func() {
		raw, err := os.ReadFile(at("nginx.pid"))
		pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || parseErr != nil || syscall.Kill(pid, syscall.SIGQUIT) != nil {
			t.Errorf("nginx was left running: %v %v", err, parseErr)
		}
	})

	profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{
		{LogicalName: "nginx", Command: nginx, Args: []string{"-c", at("nginx.conf"), "-p", root}, PassArgs: true},
	}}
	target, err := json.Marshal(relay.HostTargetConfig{CertPath: at("tls.crt"), KeyPath: at("tls.key")})
	if err != nil {
		t.Fatal(err)
	}
	const targetID = "0d9c1a52-6c1a-4f5e-9a57-0f9d2f0a1c11"
	state, err := relay.NewHostRollbackStore(at("agent-state"), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	watch := state.Files()
	runJob := func(kind string, intent any) {
		t.Helper()
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		ch := &fakeChannel{jobs: []relay.Job{{JobID: time.Now().UnixNano(), Kind: kind, Attempt: 1, Payload: payload}},
			material: map[string][]byte{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM, "credential.chain_pem": chainPEM}}
		if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, nil, profile, nil, nil, state, 1, 60); err != nil {
			t.Fatal(err)
		}
		if len(ch.reports) != 1 || ch.reports[0].outcome == relay.OutcomeFailed {
			t.Fatalf("%s reports = %+v", kind, ch.reports)
		}
	}
	runJob(relay.KindConnectorDeploy, relay.DeployIntent{Connector: "nginx", Target: "shop", TargetID: targetID, Fingerprint: fingerprint, TargetConfig: target})

	quiet := func(when string) {
		t.Helper()
		watch.Check()
		report := watch.Report()
		if report == nil || report.Watched != 2 || len(report.Changed) != 0 {
			t.Fatalf("%s: report = %+v", when, report)
		}
	}
	quiet("after the delivery")
	// Writing the same bytes again is no difference.
	writeManaged(t, at("tls.key"), keyPEM)
	quiet("after a rewrite with the same content")

	installed, err := os.Stat(at("tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	wantOwner := *installed.Sys().(*syscall.Stat_t)
	if int(wantOwner.Uid) != os.Geteuid() || int(wantOwner.Gid) != os.Getegid() {
		t.Fatal("initial delivery changed the fixture owner/group")
	}
	other := otherGroup(t, int(wantOwner.Gid))
	for _, tc := range []struct {
		name, path, difference string
		change                 func(path string)
	}{
		{"certificate deleted", at("tls.crt"), transport.ManagedFileMissing, func(p string) { check(t, os.Remove(p)) }},
		{"key deleted", at("tls.key"), transport.ManagedFileMissing, func(p string) { check(t, os.Remove(p)) }},
		{"certificate replaced", at("tls.crt"), transport.ManagedFileContent, func(p string) { writeManaged(t, p, foreignCert) }},
		{"key moved", at("tls.key"), transport.ManagedFileMissing, func(p string) { check(t, os.Rename(p, p+".bak")) }},
		{"key opened to everybody", at("tls.key"), transport.ManagedFileMode, func(p string) {
			check(t, os.Chmod(p, 0o666)) // #nosec G302 -- the fault that this case looks for (CWE-276)
		}},
		{"key given to another group", at("tls.key"), transport.ManagedFileOwner, func(p string) {
			if other < 0 {
				t.Skip("this account has only one group")
			}
			check(t, os.Chown(p, -1, other))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change(tc.path)
			if !watch.Check() {
				t.Fatal("the check saw no change")
			}
			report := watch.Report()
			if len(report.Changed) != 1 {
				t.Fatalf("changed = %+v", report.Changed)
			}
			got := report.Changed[0]
			if got.Path != tc.path || got.TargetID != targetID || got.Fingerprint != fingerprint || !slices.Contains(got.Differences, tc.difference) ||
				!got.CanRestore || got.PrivateKey != (tc.path == at("tls.key")) {
				t.Fatalf("change = %+v", got)
			}
			if watch.Check() {
				t.Fatal("the same difference was announced twice")
			}
			runJob(relay.KindConnectorRollback, relay.RollbackIntent{Connector: "nginx", Target: "shop", TargetID: targetID,
				PredecessorFingerprint: fingerprint, TargetConfig: target})
			quiet("after putting it back")
			info, err := os.Stat(at("tls.key"))
			if err != nil {
				t.Fatal(err)
			}
			owner := info.Sys().(*syscall.Stat_t)
			if info.Mode().Perm() != 0o600 || owner.Uid != wantOwner.Uid || owner.Gid != wantOwner.Gid {
				t.Fatalf("key after putting back: %v; want owner %d:%d and mode0600", info, wantOwner.Uid, wantOwner.Gid)
			}
			if out, err := run("-t"); err != nil {
				t.Fatalf("nginx refuses what was put back: %s", out)
			}
		})
	}

	// A handed-over file is watched no more, until it is delivered again.
	writeManaged(t, at("tls.crt"), foreignCert)
	watch.Check()
	change := watch.Report().Changed[0]
	watch.Release([]transport.ManagedFileRelease{{Path: change.Path, DeliveredAt: change.DeliveredAt}})
	watch.Check()
	if report := watch.Report(); report.Watched != 1 || len(report.Changed) != 0 {
		t.Fatalf("after handing over: %+v", report)
	}
	// The list survives a restart of the agent.
	reopened, err := relay.NewHostRollbackStore(at("agent-state"), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	check(t, os.Remove(at("tls.key")))
	reopened.Files().Check()
	if report := reopened.Files().Report(); report == nil || len(report.Changed) != 1 {
		t.Fatalf("after a restart: %+v", report)
	}
}

func writeManaged(t *testing.T, path string, data []byte) {
	t.Helper()
	check(t, os.WriteFile(path, data, 0o600))
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// otherGroup is a permitted group different from the saved file group, or -1.
func otherGroup(t *testing.T, savedGID int) int {
	groups, err := os.Getgroups()
	check(t, err)
	for _, group := range append(groups, os.Getegid()) {
		if group != savedGID {
			return group
		}
	}
	return -1
}
