// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A was restored after B was installed. A fresh renewal replaced A with C.
// Revoking C must replace C, even when A or B expires before C.
func TestServedRenewalAfterRollbackUsesRevokedListener(t *testing.T) {
	for _, tc := range []struct {
		name, reason        string
		earlierDue, replace bool
	}{
		{"fresh", "keyCompromise", false, true},
		{"earlier-due", "keyCompromise", true, true},
		{"cessation", "cessationOfOperation", true, false},
		{"hold", "certificateHold", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := newHealingHost(t, "renew-after-rollback.test", "720h", nil, func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
			token := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:read", "certs:issue", "connectors:read", "connectors:write")
			cert := func(fp string) store.Certificate {
				t.Helper()
				c, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fp)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			checkApplication := func(served, active, placement string) {
				t.Helper()
				code, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/identities/"+h.identityID+"/application", token, nil)
				var view struct {
					Certificate struct {
						Fingerprint, Placement string
						WaitingReason          string `json:"waiting_reason"`
					}
					Served struct{ Fingerprint string }
				}
				if code != http.StatusOK || json.Unmarshal(body, &view) != nil {
					t.Fatalf("application view HTTP %d", code)
				}
				if view.Served.Fingerprint != served || view.Certificate.Fingerprint != active || view.Certificate.Placement != placement || (placement == "waiting") != (view.Certificate.WaitingReason != "") {
					t.Errorf("application served=%s inventory=%s placement=%q, want %s %s %q", view.Served.Fingerprint, view.Certificate.Fingerprint, view.Certificate.Placement, served, active, placement)
				}
			}
			a := h.issueFirst()
			h.startRenewal("before-rollback")
			b := h.healed("before rollback", a)
			checkApplication(b, b, "on_server")
			code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/connectors/targets/"+h.target.ID+"/rollback", token, "restore-before-revocation", map[string]any{"identity_id": h.identityID, "reason": "restore the previous certificate"})
			if code != http.StatusOK {
				t.Fatalf("rollback request HTTP %d", code)
			}
			h.pass("restore the predecessor")
			if h.served() != a {
				t.Fatal("rollback did not restore the first certificate")
			}
			checkApplication(a, b, "")
			if code, _ = h.transition("/renewal/resume", map[string]any{"target_id": h.target.ID}); code != http.StatusOK {
				t.Fatalf("resume HTTP %d", code)
			}
			h.startRenewal("fresh-after-rollback")
			c := h.healed("after rollback", a)
			checkApplication(c, c, "on_server")
			h.revokeServed(tc.reason)
			if h.served() != c || cert(c).Status != "revoked" {
				t.Fatal("revocation must leave the revoked leaf on the listener until delivery")
			}
			checkApplication(c, b, "")
			identity, err := h.store.GetIdentity(ctx, h.tenant, h.identityID)
			if err != nil {
				t.Fatal(err)
			}
			start, err := orchestrator.CertificatesToRenew(ctx, h.store, h.tenant, identity)
			if err != nil {
				t.Fatal(err)
			}
			valid := len(start) == 0
			if tc.replace {
				valid = len(start) == 1 && start[0].Fingerprint == c
			}
			if !valid {
				var chosen string
				if len(start) > 0 {
					chosen = start[0].Fingerprint
				}
				t.Errorf("worker chose %q from %d candidates, served %q, replace %t", chosen, len(start), c, tc.replace)
			}
			now := time.Now().UTC()
			if tc.earlierDue {
				now = cert(a).NotAfter.UTC()
			}
			before := h.hostJobs()
			n, err := h.srv.runLifecycleOnceAt(ctx, now)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.replace {
				if n != 0 {
					t.Errorf("scheduled %d unwanted renewals for %s", n, tc.reason)
				}
				return
			}
			if n != 1 {
				t.Fatalf("first sweep queued %d replacements", n)
			}
			// The host runs a real dispatcher. A failed attempt is an error even
			// if a later check could eventually get a job to the host.
			deadline := time.Now().Add(60 * time.Second)
			for h.hostJobs() == before {
				if state := h.status(); state == "renewal_failed" || time.Now().After(deadline) {
					t.Fatalf("first sweep left the identity %s with no replacement job", state)
				}
				time.Sleep(20 * time.Millisecond)
			}
			replaced := h.healed("immediate replacement", c)
			next, prior := cert(replaced), cert(c)
			if next.ReplacesID == nil || *next.ReplacesID != prior.ID || next.Issuer != prior.Issuer || prior.Status != "revoked" {
				t.Errorf("wrong replacement lineage, want %s (%s, revoked)", prior.ID, prior.Issuer)
			}
			checkApplication(replaced, replaced, "on_server")
			runs, err := h.store.ListRotationRunsPage(ctx, h.tenant, h.identityID, "", 20)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, run := range runs {
				if run.Trigger == "scheduler" {
					count++
					if run.PredecessorFingerprint != c || run.SuccessorFingerprint != replaced || run.Status != "succeeded" {
						t.Errorf("scheduler recorded %s -> %s (%s)", run.PredecessorFingerprint, run.SuccessorFingerprint, run.Status)
					}
				}
			}
			if count != 1 {
				t.Errorf("got %d scheduled runs, want one", count)
			}
			if !tc.earlierDue {
				// A later renewal that the host really never installed must
				// still be shown as waiting next to the last verified leaf.
				h.reload = regularHostCommand(t, "/usr/bin/false")
				h.startRenewal("host-rejects-config")
				h.pass("host configuration refused")
				pending, found, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, h.identityID)
				if err != nil || !found || pending.Fingerprint == replaced || h.served() != replaced || h.pendingSlots() != 1 {
					t.Fatalf("expected a signed, uninstalled certificate: %v", err)
				}
				checkApplication(replaced, pending.Fingerprint, "waiting")
			}
		})
	}
}
