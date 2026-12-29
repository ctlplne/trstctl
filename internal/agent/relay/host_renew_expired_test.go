// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// datedRenewChannel signs each request with a certificate whose hour of
// validity started age ago.
type datedRenewChannel struct {
	renewChannel
	age time.Duration
}

func (c *datedRenewChannel) SignJobCSR(_ context.Context, _ int64, _ int, csrDER []byte) ([]byte, []byte, string, error) {
	c.signCalls++
	c.signed = append(c.signed, bytes.Clone(csrDER))
	ca, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return nil, nil, "", err
	}
	defer ca.Destroy()
	caDER, err := crypto.SelfSignedCACert(ca, "dated renewal CA", 24*time.Hour)
	if err != nil {
		return nil, nil, "", err
	}
	prepared, err := crypto.NewLeafPreparation()
	if err != nil {
		return nil, nil, "", err
	}
	prepared.ValidityAnchor = prepared.ValidityAnchor.Add(-c.age)
	leaf, err := crypto.SignLeafFromCSRWithPreparation(caDER, ca, csrDER, time.Hour, crypto.LeafProfile{}, prepared)
	if err != nil {
		return nil, nil, "", err
	}
	info, err := certinfo.Inspect(leaf.DER)
	if err != nil {
		return nil, nil, "", err
	}
	encode := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	return encode(leaf.DER), encode(caDER), info.SHA256Fingerprint, nil
}

// Outcomes that end a host renewal job must not cost the host the certificate it
// serves, and must not leave the target refusing every later renewal.
func TestHostRenewalSurvivesAJobThatEnded(t *testing.T) {
	prepareHostRenewalConnector(t)
	const current, currentKey = "CURRENT CERTIFICATE", "CURRENT KEY"
	for _, tc := range []struct {
		name       string
		age        time.Duration
		reload     connector.LocalAction
		wantDetail string
		// setAside is true when the first job's key belongs to a certificate that ended, so the
		// next job sets it aside by itself instead of waiting to hear that the job ended.
		setAside bool
	}{
		// The signer or the network was away for longer than the certificate
		// lives, and the job's retried request brought back an expired one.
		{"its certificate expired before it could be installed", 2 * time.Hour, trueAction("nginx", false), transport.HostRenewCertificateExpiredDetail, true},
		// The service refused the new certificate, and an operator started the
		// renewal again instead of waiting for the next attempt.
		{"the service refused its certificate", 0, falseAction("nginx"), transport.RenewInstallFailedConfigTest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			certPath, keyPath := filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem")
			for path, content := range map[string]string{certPath: current, keyPath: currentKey} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			state, err := relay.NewHostRollbackStore(filepath.Join(root, "state"), "tenant-a")
			if err != nil {
				t.Fatal(err)
			}
			intent := relay.DeployIntent{
				Connector: "nginx", Target: "host-a", TargetID: "target-a", IdentityID: "identity-a",
				SubjectCommonName: "host.example.test", SubjectDNSNames: []string{"host.example.test"},
				TargetConfig: renewTargetConfig(t, certPath, keyPath),
			}
			run := func(ch *datedRenewChannel, reload connector.LocalAction) report {
				t.Helper()
				reload.Timeout = 5 * time.Second
				profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{reload}}
				before := len(ch.reports)
				if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, http.DefaultClient, profile, nil, nil, state, 1, 60); err != nil {
					t.Fatal(err)
				}
				if len(ch.reports) != before+1 {
					t.Fatalf("reports = %+v, want one more than %d", ch.reports, before)
				}
				return ch.reports[before]
			}
			installed := func(path string) string {
				t.Helper()
				raw, err := os.ReadFile(path) // #nosec G304 -- test-owned directory
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}

			ch := &datedRenewChannel{age: tc.age}
			ch.jobs = []relay.Job{renewJob(t, intent)}
			// The command that stands for a failing one prints its usage on some systems.
			got := run(ch, tc.reload)
			if phrase, _, _ := strings.Cut(got.detail, "\nDetail from the host:"); got.outcome != relay.OutcomeFailed || phrase != tc.wantDetail {
				t.Fatalf("first job = %s %q, want failed %q", got.outcome, got.detail, tc.wantDetail)
			}
			if installed(certPath) != current || installed(keyPath) != currentKey {
				t.Fatal("the failed renewal replaced the certificate the host was serving")
			}

			// The next job, before the control plane says the first one ended, may not take
			// the key of a certificate that can still be installed. It sets the key of one
			// that ended aside, kept, and goes on.
			next := renewJob(t, intent)
			next.JobID = 78
			ch.age, ch.jobs = 0, []relay.Job{next}
			if tc.setAside {
				if got := run(ch, trueAction("nginx", false)); got.outcome == relay.OutcomeFailed {
					t.Fatalf("the next job = %s %q, want it to set the ended certificate's key aside and install", got.outcome, got.detail)
				}
				if kept, _ := filepath.Glob(filepath.Join(root, "state", "*.renew.set-aside-expired-*")); len(kept) != 1 {
					t.Fatalf("%d set-aside records, want the ended certificate's key kept", len(kept))
				}
				return
			}
			if got := run(ch, trueAction("nginx", false)); got.outcome != relay.OutcomeFailed || got.detail != transport.HostRenewSlotBusyDetail {
				t.Fatalf("a job that names nothing ended = %s %q, want the slot busy", got.outcome, got.detail)
			}
			intent.EndedJobIDs = []int64{78, 77}
			next = renewJob(t, intent)
			next.JobID = 79
			ch.jobs = []relay.Job{next}
			if got := run(ch, trueAction("nginx", false)); got.outcome == relay.OutcomeFailed {
				t.Fatalf("the next renewal = %s %q, want it installed", got.outcome, got.detail)
			}
			info, err := certinfo.Inspect([]byte(installed(certPath)))
			if err != nil || !info.NotAfter.After(time.Now()) {
				t.Fatalf("installed certificate = %v valid until %v, want a valid one", err, info.NotAfter)
			}
			if len(ch.signed) != 2 || bytes.Equal(ch.signed[0], ch.signed[1]) {
				t.Fatal("the next renewal did not make its own key and request")
			}
		})
	}
}
