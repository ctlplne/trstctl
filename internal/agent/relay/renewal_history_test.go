// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// The local action is this test binary. Only the selected stage fails.
// Its private diagnostic must never reach the process log, file or receipt.
func TestRenewalDiagnosticAction(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || len(os.Args) < i+3 || os.Args[i+1] != "relay-test-diagnostic" {
		return
	}
	if os.Args[i+2] == "reload" && os.Args[len(os.Args)-1] == "-t" {
		return
	}
	_, _ = os.Stderr.WriteString("permission denied reading local-only-test-path\n")
	os.Exit(17)
}

func TestHostRenewalFailuresReachTheLocalDeploymentHistory(t *testing.T) {
	var output bytes.Buffer
	saved := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(saved) })
	history, err := relay.OpenDeployFailureLog(filepath.Join(t.TempDir(), "deploy-failures.jsonl"), 200)
	if err != nil {
		t.Fatal(err)
	}
	relay.SetDeployFailureLog(history)
	t.Cleanup(func() { relay.SetDeployFailureLog(nil) })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, _ := hostServerCredential(t, "edge.example.test")
	der, err := certinfo.LeafDER(cert)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tlsprobe.NewServingTestServerChain([][]byte{der}, key)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for i, tc := range []struct{ stage, detail, hint string }{
		{"configuration", transport.RenewInstallFailedConfigTest, "configuration test"},
		{"reload", transport.RenewInstallFailedReload, "reload"},
		{"verify", "", "listener"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			root := t.TempDir()
			config := hostProfileForNginx(t, root)
			intent := relay.DeployIntent{
				Connector: "nginx", Target: "edge", TargetID: "target-a",
				SubjectCommonName: "edge.example.test", SubjectDNSNames: []string{"edge.example.test"},
				TargetConfig: renewTargetConfig(t, filepath.Join(root, "server.crt"), filepath.Join(root, "server.key")),
			}
			want := relay.OutcomeFailed
			if tc.stage == "verify" {
				intent.VerifyAddress = listener.Addr
				intent.VerifyServerName = "edge.example.test"
				want = transport.OutcomeVerifyFailed
			} else {
				action := &config.Actions[0]
				action.Command = exe
				action.Args = []string{"-test.run=^TestRenewalDiagnosticAction$", "--", "relay-test-diagnostic", tc.stage}
				action.PassArgs = true
				// The switch a profile sets for a program that prints secrets.
				action.HideOutput = true
			}
			job := renewJob(t, intent)
			job.Attempt = i + 1
			ch := &renewChannel{certPEM: []byte("ISSUED-LEAF\n")}
			ch.jobs = []relay.Job{job}
			if _, err := relay.RunOnceWithHost(t.Context(), ch, http.DefaultClient, config, 1, 60); err != nil {
				t.Fatal(err)
			}
			if ch.signCalls != 1 || len(ch.reports) != 1 || ch.reports[0].outcome != want {
				t.Fatalf("signatures=%d reports=%d, expected one %s report", ch.signCalls, len(ch.reports), want)
			}
			if tc.detail != "" && ch.reports[0].detail != tc.detail {
				t.Errorf("unexpected public failure category: %q", ch.reports[0].detail)
			}
			entries, err := relay.ReadDeployFailures(history.Path())
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != i+1 {
				t.Fatalf("after %s failure, local history contains %d records, want %d", tc.stage, len(entries), i+1)
			}
			entry := entries[i]
			if entry.At.IsZero() || entry.JobID != job.JobID || entry.Attempt != job.Attempt || entry.Connector != "nginx" || entry.Target != "edge" || entry.Step != tc.stage || !strings.Contains(entry.Reason, tc.hint) || !strings.Contains(entry.Reason, "Next step") {
				t.Errorf("incomplete diagnostic for job %d attempt %d, step %q", entry.JobID, entry.Attempt, entry.Step)
			}
			if tc.stage != "verify" && !strings.Contains(entry.Reason, "status 17") {
				t.Error("missing host command exit status")
			}
			if tc.stage != "verify" && !strings.Contains(entry.Reason, "permission denied") {
				t.Error("missing local permission hint")
			}
			if tc.stage == "configuration" && !strings.Contains(entry.Reason, "nginx -t") {
				t.Error("missing the command that shows the service's own message")
			}
			if strings.Contains(entry.Reason+output.String()+ch.reports[0].detail, "local-only-test-path") {
				t.Error("private command output escaped")
			}
		})
	}
}

// A later successful installation has a live readback. It must not erase
// the earlier local failure, or make the reader think a second failure occurred.
func TestDeploymentRetryKeepsFailedAttemptInLocalHistory(t *testing.T) {
	root := t.TempDir()
	history, err := relay.OpenDeployFailureLog(filepath.Join(root, "deploy-failures.jsonl"), 200)
	if err != nil {
		t.Fatal(err)
	}
	relay.SetDeployFailureLog(history)
	t.Cleanup(func() { relay.SetDeployFailureLog(nil) })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, fingerprint := hostServerCredential(t, "edge.example.test")
	der, err := certinfo.LeafDER(cert)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tlsprobe.NewServingTestServerChain([][]byte{der}, key)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := renewTargetConfig(t, filepath.Join(root, "server.crt"), filepath.Join(root, "server.key"))
	job := intentJob(t, 78, relay.DeployIntent{Connector: "nginx", Target: "edge", TargetID: "target-a", Fingerprint: fingerprint, TargetConfig: config, VerifyAddress: listener.Addr, VerifyServerName: "edge.example.test"})
	var first relay.DeployFailure
	for attempt := 1; attempt <= 2; attempt++ {
		profile := hostProfileForNginx(t, root)
		want := transport.OutcomeVerified
		if attempt == 1 {
			action := &profile.Actions[0]
			action.Command = exe
			action.Args = []string{"-test.run=^TestRenewalDiagnosticAction$", "--", "relay-test-diagnostic", "configuration"}
			action.PassArgs = true
			want = relay.OutcomeFailed
		}
		job.Attempt = attempt
		ch := &fakeChannel{jobs: []relay.Job{job}, material: map[string][]byte{"credential.cert_pem": bytes.Clone(cert), "credential.key_pem": bytes.Clone(key)}}
		if _, err := relay.RunOnceWithHost(t.Context(), ch, http.DefaultClient, profile, 1, 60); err != nil {
			t.Fatal(err)
		}
		if len(ch.reports) != 1 || ch.reports[0].outcome != want {
			t.Fatalf("expected one %s report for attempt %d", want, attempt)
		}
		if attempt == 1 {
			// The phrase stays fixed; what the action wrote follows it for the console.
			phrase, said := transport.SplitHostDetail(ch.reports[0].detail)
			if phrase != "connector deploy failed against the target" || !strings.Contains(strings.Join(said, "\n"), "local-only-test-path") {
				t.Fatalf("failed delivery detail = %q", ch.reports[0].detail)
			}
		}
		entries, err := relay.ReadExistingDeployFailures(history.Path())
		if err != nil || len(entries) != 1 {
			t.Fatalf("history after attempt %d has %d entries: %v", attempt, len(entries), err)
		}
		if attempt == 1 {
			first = entries[0]
			if first.Step != "configuration" || first.Attempt != 1 || first.JobID != 78 || !strings.Contains(first.Reason, "permission denied") || strings.Contains(first.Reason, "local-only-test-path") {
				t.Fatal("missing or unsafe service action diagnosis")
			}
		} else if first != entries[0] {
			t.Fatal("retry altered historical failure")
		}
	}
}
