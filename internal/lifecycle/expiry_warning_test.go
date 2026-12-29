// SPDX-License-Identifier: BUSL-1.1

package lifecycle

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestAutomaticRenewalWarningWaitsForAnOverdueRenewalOfAShortCertificate(t *testing.T) {
	renewBefore := 30 * 24 * time.Hour
	issued := time.Date(2026, 12, 21, 6, 17, 54, 0, time.UTC)
	cert := func(signed time.Duration) store.Certificate {
		notBefore, notAfter := issued.Add(-5*time.Minute), issued.Add(signed-5*time.Minute)
		anchor := issued
		return store.Certificate{NotBefore: &notBefore, NotAfter: &notAfter, ValidityAnchor: &anchor, Source: "issued", IssuanceIdempotencyKey: "issue-1"}
	}
	// An eight-minute evaluation leaf: no warning at issuance, a warning once
	// the renewal window (ending 80 seconds before expiry) has passed.
	short := cert(8 * time.Minute)
	if automaticRenewalWarningDue(short, issued.Add(time.Second), renewBefore) {
		t.Fatal("a fresh eight-minute leaf warned at issuance")
	}
	if automaticRenewalWarningDue(short, short.NotAfter.Add(-81*time.Second), renewBefore) {
		t.Fatal("warned before the renewal window ended")
	}
	if !automaticRenewalWarningDue(short, short.NotAfter.Add(-80*time.Second), renewBefore) {
		t.Fatal("no warning once renewal is overdue")
	}
	// A seven-day leaf waits for its last sixth, 28 hours before expiry.
	week := cert(7 * 24 * time.Hour)
	if automaticRenewalWarningDue(week, issued.Add(24*time.Hour), renewBefore) {
		t.Fatal("a seven-day leaf warned a day after issuance")
	}
	if !automaticRenewalWarningDue(week, week.NotAfter.Add(-27*time.Hour), renewBefore) {
		t.Fatal("an overdue seven-day leaf did not warn")
	}
	// A ninety-day leaf renewed thirty days before its end is late with fifteen
	// days left, not when a longer warning period begins.
	quarter := cert(90 * 24 * time.Hour)
	if automaticRenewalWarningDue(quarter, quarter.NotAfter.Add(-16*24*time.Hour), renewBefore) {
		t.Fatal("a healthy ninety-day leaf warned before its renewal was late")
	}
	if !automaticRenewalWarningDue(quarter, quarter.NotAfter.Add(-14*24*time.Hour), renewBefore) {
		t.Fatal("a late ninety-day renewal did not warn")
	}
	// The renewal starts a day before the end of a seven-day leaf: nobody is
	// told at issuance, and a person has twelve hours once it is late.
	if automaticRenewalWarningDue(week, issued.Add(time.Hour), 24*time.Hour) {
		t.Fatal("a seven-day leaf renewed a day before expiry warned at issuance")
	}
	if !automaticRenewalWarningDue(week, week.NotAfter.Add(-11*time.Hour), 24*time.Hour) {
		t.Fatal("a late renewal of a seven-day leaf did not warn")
	}
	// A discovered certificate has no issuance anchor: its signed start counts.
	notBefore, notAfter := issued, issued.Add(10*24*time.Hour)
	discovered := store.Certificate{NotBefore: &notBefore, NotAfter: &notAfter, Source: "discovered"}
	if automaticRenewalWarningDue(discovered, issued.Add(time.Hour), renewBefore) {
		t.Fatal("a fresh ten-day discovered certificate warned")
	}
	if !automaticRenewalWarningDue(discovered, notAfter.Add(-24*time.Hour), renewBefore) {
		t.Fatal("an expiring discovered certificate did not warn")
	}
	// Missing validity keeps the configured warning.
	if !automaticRenewalWarningDue(store.Certificate{NotAfter: &notAfter}, issued, renewBefore) {
		t.Fatal("a certificate without a start lost its warning")
	}
}

func TestExpiryDetailSaysWhichClientDidNotRenew(t *testing.T) {
	cert := store.Certificate{Subject: "CN=pump-7", SANs: []string{"pump-7.plant.example.test"}}
	for _, tc := range []struct {
		client string
		want   []string
	}{
		{"", []string{"certificate expiring within the alert window"}},
		{"EST", []string{"has not asked for a new certificate", "pump-7.plant.example.test", "EST enrollment", "device is running"}},
		{store.KubernetesClient, []string{"has not asked for a new certificate", "pump-7.plant.example.test", "Kubernetes cluster", "controller"}},
	} {
		got := expiryDetail(cert, tc.client)
		for _, part := range tc.want {
			if !strings.Contains(got, part) {
				t.Errorf("detail for %q is %q; want it to contain %q", tc.client, got, part)
			}
		}
	}
	many := store.Certificate{SANs: []string{"a.test", "b.test", "c.test", "d.test", "e.test"}}
	if got := certificateNames(many); got != "a.test, b.test, c.test and 2 more" {
		t.Errorf("names %q", got)
	}
	if got := certificateNames(store.Certificate{Subject: "CN=only-subject"}); got != "CN=only-subject" {
		t.Errorf("names %q", got)
	}
}

func TestExpiryDetailForACACertificateSaysWhatEndsWithIt(t *testing.T) {
	cert := store.Certificate{Subject: "CN=mesh issuing ca", Source: store.CertificateSourceCASigned}
	got := expiryDetail(cert, "")
	for _, part := range []string{"CA certificate", "does not hold", "every certificate below it stops validating", "sign it before then"} {
		if !strings.Contains(got, part) {
			t.Errorf("detail %q does not say %q", got, part)
		}
	}
	if strings.Contains(got, "alert window") || strings.Contains(got, "renew") {
		t.Errorf("detail %q speaks of a renewal that trstctl cannot make", got)
	}
}
