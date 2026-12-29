// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/profile"
)

func TestDurableProviderLifetime(t *testing.T) {
	const week = 168 * time.Hour
	service := &IssuanceService{outboxAuthorityID: "ridge"}
	req := IssueRequest{TTL: week, ProfileName: "web", profileRevision: &ExternalProfileRevision{Version: 1}, resolvedProfile: &profile.CertificateProfile{MaxValidity: profile.Duration(week)}}
	before := newExternalIssuePayload("ridge", req)
	old, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	WithIssuerLifetime(30*time.Second, 365*24*time.Hour)(service)
	cmd, err := service.providerPayload(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	// An operator can change the Vault role while the worker is down.
	WithIssuerLifetime(90*time.Second, 365*24*time.Hour)(service)
	var stored ExternalIssuePayload
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.TTLNanos != int64(week) || stored.IssueRequest().TTL != week-30*time.Second || req.TTL != week {
		t.Fatal("reviewed or dispatched TTL changed on replay")
	}
	var legacy ExternalIssuePayload
	if err := json.Unmarshal(old, &legacy); err != nil || legacy.IssueRequest().TTL != week {
		t.Fatal("legacy command changed")
	}
	for _, tc := range []struct {
		name                     string
		ttl, max, backdate, want time.Duration
		fail                     bool
	}{
		{"custom role", week, week, 90 * time.Second, week - 90*time.Second, false},
		{"fallback capped", 0, week, 30 * time.Second, week - 30*time.Second, false},
		{"unbounded", week, 0, 30 * time.Second, week, false},
		{"under ceiling", time.Hour, week, 30 * time.Second, time.Hour, false},
		{"zero backdate", week, week, 0, week, false},
		{"fractional ceiling", week, week + time.Millisecond, 30 * time.Second, week - 30*time.Second, false},
		{"too short", time.Second, 30 * time.Second, 30 * time.Second, 0, true},
		{"no whole second", time.Second, 30*time.Second + time.Millisecond, 30 * time.Second, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			WithIssuerLifetime(tc.backdate, 365*24*time.Hour)(service)
			req.TTL = tc.ttl
			req.resolvedProfile.MaxValidity = profile.Duration(tc.max)
			cmd, err := service.providerPayload(req)
			if tc.fail {
				if !errors.Is(err, ErrExternalProfileRefused) {
					t.Fatalf("expected refusal, got %v", err)
				}
				return
			}
			if err != nil || cmd.IssueRequest().TTL != tc.want {
				t.Fatalf("got %s, %v", cmd.IssueRequest().TTL, err)
			}
		})
	}
}

func TestSignedProfileFailureObservation(t *testing.T) {
	const code = "external_ca_profile_refused"
	if enrollmentdiag.VaultSigningClass(code) != "" {
		t.Fatal("a rejected certificate cannot authorize Vault resubmission")
	}
	for _, state := range []error{ErrExternalIssuePending, ErrExternalIssueIncomplete} {
		e := ExternalIssueObservation(observedIssueError(code, state))
		var safe interface{ SafeDeliveryClass() string }
		if !errors.Is(e, state) || !errors.As(e, &safe) || safe.SafeDeliveryClass() != code {
			t.Fatalf("lost signed refusal: %v", e)
		}
		if ExternalIssueObservation(observedIssueError(code+" raw provider text", state)) != nil {
			t.Fatal("provider text leaked")
		}
	}
}
