// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateLegacyImportReadsOnlyTheExactSignedStart(t *testing.T) {
	start := time.Date(2031, 1, 2, 0, 0, 0, 0, time.UTC)
	end := start.Add(48 * time.Hour)
	der, err := certtest.TLSLeaf("inventory.example.test", start, end)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	record := store.Certificate{Source: "switching:legacy", Status: "active", NotAfter: &end, CertificateDER: der, Fingerprint: info.SHA256Fingerprint}
	before := start.Add(-time.Minute)
	if r := toCertificateResponseAt(record, before); r.NotBefore == nil || !r.NotBefore.Equal(start) || r.Status != "not_yet_valid" {
		t.Fatalf("future leaf has start %v and status %q", r.NotBefore, r.Status)
	}
	if got := toCertificateResponseAt(record, start).Status; got != "active" {
		t.Fatalf("at start: %s", got)
	}
	if got := toCertificateResponseAt(record, end.Add(time.Second)).Status; got != "expired" {
		t.Fatalf("after expiry: %s", got)
	}
	if record.NotBefore != nil {
		t.Fatal("read changed historical record")
	}
	for _, mutate := range []func(*store.Certificate){
		func(c *store.Certificate) { c.Fingerprint = "another-leaf" },
		func(c *store.Certificate) { c.NotAfter = &start },
		func(c *store.Certificate) { c.CertificateDER = nil },
		func(c *store.Certificate) { c.CertificateDER = []byte("invalid") },
		func(c *store.Certificate) { c.Source = "other" },
	} {
		row := record
		mutate(&row)
		if got := toCertificateResponseAt(row, before); got.NotBefore != nil {
			t.Fatalf("unbound start %v", got.NotBefore)
		}
	}
}

func TestCertificateInventoryValidityAndLifecycle(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	for _, tc := range []struct {
		name, state, want string
		from, until       *time.Time
	}{
		{"expired inventory", "active", "expired", nil, &past},
		{"not yet valid", "active", "not_yet_valid", &future, nil},
		{"current", "active", "active", &past, &future},
		{"revocation takes precedence", "revoked", "revoked", nil, &past},
		{"supersession takes precedence", "superseded", "superseded", nil, &past},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := "owner-1"
			c := store.Certificate{Status: tc.state, NotBefore: tc.from, NotAfter: tc.until, OwnerID: &owner}
			b, err := json.Marshal(toCertificateResponse(c))
			if err != nil {
				t.Fatal(err)
			}
			var response struct {
				Status          string `json:"status"`
				LifecycleStatus string `json:"lifecycle_status"`
				OwnerID         string `json:"owner_id"`
			}
			if err := json.Unmarshal(b, &response); err != nil {
				t.Fatal(err)
			}
			if response.Status != tc.want || response.LifecycleStatus != tc.state || response.OwnerID != owner {
				t.Errorf("inventory status %q, lifecycle %q, owner %q; want %q, %q, %q", response.Status, response.LifecycleStatus, response.OwnerID, tc.want, tc.state, owner)
			}
		})
	}
}

func TestCertificateHealthUsesOneSnapshotForValidity(t *testing.T) {
	from := time.Date(2042, 1, 2, 3, 4, 5, 0, time.UTC)
	until := from.Add(time.Hour)
	record := store.Certificate{Status: "active", NotBefore: &from, NotAfter: &until}
	for _, tc := range []struct {
		at   time.Time
		want string
	}{
		{from.Add(-time.Nanosecond), "not_yet_valid"},
		{from, "active"},
		{until.Add(-time.Nanosecond), "active"},
		{until.Add(time.Nanosecond), "expired"},
	} {
		snapshot := store.CertificateHealthSnapshot{GeneratedAt: tc.at, Expiring: []store.Certificate{record}}
		items := toCertificateHealthDashboard(snapshot).Expiring
		if len(items) != 1 || items[0].Status != tc.want {
			t.Fatalf("snapshot %s: got %+v, want %s", tc.at, items, tc.want)
		}
		if (items[0].DaysRemaining < 0) != (tc.want == "expired") {
			t.Fatalf("snapshot %s has %d days remaining for %s", tc.at, items[0].DaysRemaining, tc.want)
		}
	}
}
