// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// One certificate is one record in the ownership list, with the other places it was found listed below.
func TestOwnershipAttributionFoldsRecordsOfOneCertificateIntoOne(t *testing.T) {
	owner := &ownershipAttributionOwner{ID: "o1", Kind: "team", Name: "web"}
	records := []ownershipAttributionItem{
		{ID: "finding/1", Kind: "certificate", Source: "discovery_finding", Ref: "10.0.0.1:443", Fingerprint: "aa", AttributionStatus: "attributed", Owner: owner, AttributionSource: "owner_id"},
		{ID: "finding/2", Kind: "certificate", Source: "discovery_finding", Ref: "/etc/ssl/site.pem", Fingerprint: "aa", AttributionStatus: "orphaned"},
		{ID: "cert/1", Kind: "certificate", Source: "certificate", Fingerprint: "aa", AttributionStatus: "orphaned", AttributionSource: "none"},
		{ID: "cert/2", Kind: "certificate", Source: "certificate", Fingerprint: "bb", AttributionStatus: "orphaned"},
		{ID: "token/1", Kind: "token", Source: "api_token"},
		{ID: "finding/3", Kind: "ssh_key", Source: "discovery_finding", Ref: "web-1:/home/a", Fingerprint: "cc", AttributionStatus: "orphaned"},
		{ID: "finding/4", Kind: "ssh_key", Source: "discovery_finding", Ref: "web-2:/home/b", Fingerprint: "cc", AttributionStatus: "orphaned"},
	}
	got := foldAttributionPlaces(records)
	if len(got) != 5 {
		t.Fatalf("%d records, want 5: one per certificate, the token, and each place of the SSH key, which can have an owner of its own", len(got))
	}
	first := got[0]
	if first.ID != "cert/1" || len(first.Places) != 2 || first.Owner == nil || first.AttributionStatus != "attributed" || first.AttributionSource != "owner_id" {
		t.Fatalf("folded record %+v; want the stored certificate with two places and the owner a finding of it had", first)
	}
}

// A private key file is not an SSH key.
func TestPrivateKeyFilesAreNotSSHKeys(t *testing.T) {
	if got := normalizeNHIInventoryKind("private_key"); got != "private_key" {
		t.Fatalf("private key file listed as %q", got)
	}
	if got := normalizeNHIInventoryKind("ssh_key"); got != "ssh_key" {
		t.Fatalf("ssh key listed as %q", got)
	}
}

func TestReplacedNoteNamesAddressAndDate(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	got := replacedNote(store.Certificate{ReplacedAtAddress: "10.0.0.1:443", ReplacedAt: &at})
	if got != "Replaced: a scan on 2026-12-25 read another certificate at 10.0.0.1:443." || replacedNote(store.Certificate{}) != "" {
		t.Fatalf("note %q", got)
	}
}
