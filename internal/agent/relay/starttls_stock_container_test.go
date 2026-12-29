// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

const (
	startTLSInner = "TRSTCTL_STARTTLS_INNER"
	startTLSImage = "trstctl-test-starttls:bookworm"
)

// TestStartTLSAgainstStockMailAndDirectoryServers runs the agent beside Debian's own
// Postfix, Dovecot and OpenLDAP in one container. It needs Docker and, the first time, the
// Debian package mirror to build the image.
func TestStartTLSAgainstStockMailAndDirectoryServers(t *testing.T) {
	if os.Getenv(startTLSInner) != "" {
		t.Skip("this is the run inside the container")
	}
	docker := func(timeout time.Duration, stdin string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed test operations (CWE-78)
		cmd.Stdin = strings.NewReader(stdin)
		return cmd.CombinedOutput()
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker is required: %v", err)
	}
	if out, err := docker(30*time.Second, "", "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker daemon is required: %v\n%s", err, out)
	}
	if _, err := docker(30*time.Second, "", "image", "inspect", startTLSImage); err != nil {
		const recipe = "FROM debian:bookworm-slim\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix dovecot-imapd dovecot-pop3d slapd openssl && rm -rf /var/lib/apt/lists/*\n"
		if out, err := docker(10*time.Minute, recipe, "build", "-t", startTLSImage, "-"); err != nil {
			t.Skipf("the image with Postfix, Dovecot and OpenLDAP cannot be built: %v\n%s", err, out)
		}
	}
	work := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", filepath.Join(work, "relay.test"), ".") // #nosec G204 -- fixed test build (CWE-78)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the agent's test for Linux: %v\n%s", err, out)
	}
	out, err := docker(5*time.Minute, "", "run", "--rm", "--network", "none", "--hostname", "mail.lab.test",
		"-e", startTLSInner+"=1", "-v", work+":/work:ro", startTLSImage,
		"/work/relay.test", "-test.run", "^TestStartTLSInsideTheStockServers$", "-test.v")
	if err != nil || !strings.Contains(string(out), "STARTTLS_STOCK_OK") {
		t.Fatalf("the run beside the stock servers: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

// stockListener is one plain-text port of a stock server.
type stockListener struct{ protocol, address string }

// TestStartTLSInsideTheStockServers delivers, checks, renews and restores a certificate as
// the host's agent does, and looks at every listener after each step.
func TestStartTLSInsideTheStockServers(t *testing.T) {
	if os.Getenv(startTLSInner) == "" {
		t.Skip("runs inside the container that TestStartTLSAgainstStockMailAndDirectoryServers starts")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the servers' own users read the certificates (CWE-276)
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	shell := func(script string) {
		t.Helper()
		// Output goes to a file: a daemon that keeps a pipe open would hold the test.
		cmd := exec.Command("/bin/sh", "-ec", "exec >"+at("shell.log")+" 2>&1\n"+script) // #nosec G204 -- fixed lab setup (CWE-78)
		if err := cmd.Run(); err != nil {
			out, _ := os.ReadFile(at("shell.log")) // #nosec G304 -- the test's own directory (CWE-22)
			t.Fatalf("%v\n%s", err, out)
		}
	}
	script := func(name, body string) string {
		t.Helper()
		if err := os.WriteFile(at(name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { // #nosec G306 -- the action is an executable (CWE-276)
			t.Fatal(err)
		}
		return at(name)
	}
	for _, name := range []string{"postfix", "dovecot", "ldap"} {
		shell("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=placeholder -keyout " + at(name+".key") + " -out " + at(name+".crt"))
	}
	dovecot := "protocols = imap pop3\nlisten = 127.0.0.1\nssl = yes\nssl_cert = <" + at("dovecot.crt") + "\nssl_key = <" + at("dovecot.key") +
		"\nlog_path = " + at("dovecot.log") + "\nmail_location = mbox:/tmp/mail:INBOX=/tmp/mail/inbox\n" +
		"passdb {\n  driver = static\n  args = nopassword\n}\nuserdb {\n  driver = static\n  args = uid=nobody gid=nogroup home=/tmp\n}\n"
	slapd := "include /etc/ldap/schema/core.schema\nmodulepath /usr/lib/ldap\nmoduleload back_mdb\nTLSCertificateFile " + at("ldap.crt") +
		"\nTLSCertificateKeyFile " + at("ldap.key") + "\npidfile " + at("slapd.pid") + "\ndatabase mdb\nsuffix dc=lab,dc=test\ndirectory " + at("ldapdb") + "\n"
	for name, body := range map[string]string{"dovecot.conf": dovecot, "slapd.conf": slapd} {
		if err := os.WriteFile(at(name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	startSlapd := "/usr/sbin/slapd -f " + at("slapd.conf") + " -h ldap://127.0.0.1:389"
	restartSlapd := script("slapd-action", "[ \"$1\" = \"-t\" ] && exit 0\nkill \"$(cat "+at("slapd.pid")+")\"\n"+
		"for i in $(seq 50); do [ -e "+at("slapd.pid")+" ] || break; sleep 0.1; done\n"+startSlapd)
	shell("mkdir " + at("ldapdb") + "\n" +
		"postconf -e myhostname=mail.lab.test inet_interfaces=loopback-only smtpd_tls_security_level=may maillog_file=/var/log/postfix.log " +
		"smtpd_tls_cert_file=" + at("postfix.crt") + " smtpd_tls_key_file=" + at("postfix.key") + "\n" +
		"echo 'submission inet n - y - - smtpd' >> /etc/postfix/master.cf\n" +
		"postfix start\ndovecot -c " + at("dovecot.conf") + "\n" + startSlapd)

	profile := connector.LocalOpsConfig{AllowedRoots: []string{dir}, Actions: []connector.LocalAction{
		{LogicalName: "postfix", Command: script("postfix-action", `exec /usr/sbin/postfix "$@"`), PassArgs: true, Timeout: time.Minute},
		{LogicalName: "doveconf", Command: script("doveconf-action", "exec /usr/bin/doveconf -c "+at("dovecot.conf")+` "$@"`), PassArgs: true, Timeout: time.Minute},
		{LogicalName: "doveadm", Command: script("doveadm-action", "exec /usr/bin/doveadm -c "+at("dovecot.conf")+` "$@"`), PassArgs: true, Timeout: time.Minute},
		{LogicalName: "nginx", Command: restartSlapd, PassArgs: true, Timeout: time.Minute},
	}}
	config := func(fields map[string]string) json.RawMessage {
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, service := range []struct {
		connector string
		config    json.RawMessage
		deliver   stockListener
		also      []stockListener
	}{
		{"postfix", config(map[string]string{"postfix_cert_path": at("postfix.crt"), "postfix_key_path": at("postfix.key"),
			"dovecot_cert_path": at("dovecot.crt"), "dovecot_key_path": at("dovecot.key")}),
			stockListener{"smtp 25", "127.0.0.1:25"},
			[]stockListener{{"smtp 587", "127.0.0.1:587"}, {"imap 143", "127.0.0.1:143"}, {"pop3 110", "127.0.0.1:110"}}},
		{"nginx", config(map[string]string{"cert_path": at("ldap.crt"), "key_path": at("ldap.key")}),
			stockListener{"ldap 389", "127.0.0.1:389"}, nil},
	} {
		ledger, err := relay.NewHostRollbackStore(filepath.Join(t.TempDir(), "ledger"), "tenant-starttls")
		if err != nil {
			t.Fatal(err)
		}
		run := func(ch relay.Channel) {
			t.Helper()
			if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, http.DefaultClient, profile, nil, nil, ledger, 1, 120); err != nil {
				t.Fatal(err)
			}
		}
		// look repeats the check of every listener, as the hourly sweep does.
		look := func(step, fingerprint string) {
			t.Helper()
			intent := relay.EndpointVerifyIntent{Vantage: transport.VantageLocal}
			for _, l := range append([]stockListener{service.deliver}, service.also...) {
				intent.Endpoints = append(intent.Endpoints, relay.EndpointExpectation{EndpointID: l.protocol, Address: l.address,
					ServerName: "mail.lab.test", Connector: service.connector, Fingerprint: fingerprint})
			}
			payload, err := json.Marshal(intent)
			if err != nil {
				t.Fatal(err)
			}
			ch := &fakeChannel{jobs: []relay.Job{{JobID: 90, Attempt: 1, Kind: relay.KindEndpointLocalVerify, Payload: payload}}}
			run(ch)
			var report relay.EndpointVerifyReport
			if len(ch.reports) != 1 || json.Unmarshal([]byte(ch.reports[0].detail), &report) != nil || len(report.Results) != len(intent.Endpoints) {
				t.Fatalf("%s: reports %+v", step, ch.reports)
			}
			for _, r := range report.Results {
				if !r.Transcript.Reached || r.Transcript.Mismatch != "" {
					t.Fatalf("%s: %s: %s %s", step, r.EndpointID, r.Detail, r.Transcript.Error)
				}
				t.Logf("%s: %s presents the certificate", step, r.EndpointID)
			}
		}
		install := func(step string, job int64) string {
			t.Helper()
			ch := &renewChannel{certPEM: []byte("ISSUED-LEAF\n")}
			queued := renewJob(t, relay.DeployIntent{Connector: service.connector, Target: "mail01", TargetID: "t-" + service.connector,
				SubjectCommonName: "mail.lab.test", SubjectDNSNames: []string{"mail.lab.test"},
				TargetConfig: service.config, VerifyAddress: service.deliver.address, VerifyServerName: "mail.lab.test"})
			queued.JobID = job
			ch.jobs = []relay.Job{queued}
			run(ch)
			if len(ch.reports) != 1 || ch.reports[0].outcome != transport.OutcomeVerified {
				t.Fatalf("%s: reports %+v", step, ch.reports)
			}
			look(step, ch.fpr)
			return ch.fpr
		}
		first := install("delivery", 1)
		second := install("renewal", 2)
		payload, err := json.Marshal(relay.RollbackIntent{Connector: service.connector, Target: "mail01", TargetID: "t-" + service.connector,
			TargetConfig: service.config, PredecessorFingerprint: first, SuccessorFingerprint: second,
			VerifyAddress: service.deliver.address, VerifyServerName: "mail.lab.test"})
		if err != nil {
			t.Fatal(err)
		}
		ch := &fakeChannel{jobs: []relay.Job{{JobID: 3, Attempt: 1, Kind: "connector.rollback", Payload: payload}}}
		run(ch)
		if len(ch.reports) != 1 || ch.reports[0].outcome != transport.OutcomeVerified {
			t.Fatalf("restore: reports %+v", ch.reports)
		}
		look("restore", first)
	}
	t.Log("STARTTLS_STOCK_OK")
}
