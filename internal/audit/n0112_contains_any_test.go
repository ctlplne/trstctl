// SPDX-License-Identifier: BUSL-1.1

package audit_test

import (
	"context"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
)

// N0112: one search answers for many subjects, and each record it returns
// carries the hash it has in the tenant's full chain, so a reference to it can
// be checked against an unfiltered export.
func TestN0112OneSearchForManySubjectsKeepsFullChainHashes(t *testing.T) {
	log := openLog(t)
	ctx := context.Background()
	add := func(tenant, typ, data string) {
		t.Helper()
		if _, err := log.Append(ctx, events.Event{Type: typ, TenantID: tenant, Data: []byte(data)}); err != nil {
			t.Fatal(err)
		}
	}
	add(tenantA, "identity.issued", `{"certificate_id":"cert-one"}`)
	add(tenantA, "identity.deployed", `{"note":"unrelated"}`)
	add(tenantB, "identity.issued", `{"certificate_id":"cert-one"}`) // another tenant's event
	add(tenantA, "identity.renewed", `{"fingerprint":"AA:BB","certificate_id":"cert-two"}`)
	add(tenantA, "identity.revoked", `{"certificate_id":"cert-one","also":"cert-two"}`)

	svc := newService(t, log)
	full, err := svc.Search(ctx, audit.Query{TenantID: tenantA})
	if err != nil {
		t.Fatal(err)
	}
	hashBySequence := map[uint64]string{}
	for _, r := range full {
		hashBySequence[r.Sequence] = r.Hash
	}

	terms := []string{"cert-one", "aa:bb", "never-mentioned"}
	got, err := svc.Search(ctx, audit.Query{TenantID: tenantA, ContainsAny: terms, FullChainHashes: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("matched %d records, want the 3 that name a subject", len(got))
	}
	named := map[string]int{}
	for _, r := range got {
		if r.TenantID != tenantA {
			t.Fatal("another tenant's record was returned")
		}
		if r.Hash == "" || r.Hash != hashBySequence[r.Sequence] {
			t.Fatalf("record %d carries hash %q, the full chain has %q", r.Sequence, r.Hash, hashBySequence[r.Sequence])
		}
		for _, term := range audit.RecordMentions(r, terms) {
			named[term]++
		}
	}
	if fmt.Sprint(named) != fmt.Sprint(map[string]int{"cert-one": 2, "aa:bb": 1}) {
		t.Fatalf("records per subject = %v", named)
	}

	// The same subjects, searched one at a time, find the same records.
	for term, want := range map[string]int{"cert-one": 2, "aa:bb": 1, "never-mentioned": 0} {
		single, err := svc.Search(ctx, audit.Query{TenantID: tenantA, Contains: term})
		if err != nil || len(single) != want {
			t.Fatalf("single search %q = %d records (%v), want %d", term, len(single), err, want)
		}
	}
	// Without the flag a filtered result is still a chain of its own.
	plain, err := svc.Search(ctx, audit.Query{TenantID: tenantA, ContainsAny: terms})
	if err != nil || len(plain) != 3 {
		t.Fatalf("plain filtered search = %d records, %v", len(plain), err)
	}
	if _, err := audit.VerifyChain(plain); err != nil {
		t.Fatalf("a filtered result no longer verifies as its own chain: %v", err)
	}
}

func TestAssuranceSelectsOnlyExactOriginIDsWithFullChainHashes(t *testing.T) {
	ctx := t.Context()
	log := openLog(t)
	add := func(tenant, kind, data string) string {
		t.Helper()
		event, err := log.Append(ctx, events.Event{TenantID: tenant, Type: kind, Data: []byte(data)})
		if err != nil {
			t.Fatal(err)
		}
		return event.ID
	}
	origin := add(tenantA, "identity.issued", "{}")
	add(tenantA, "identity.issued", fmt.Sprintf(`{"note":%q}`, origin))
	neighbor := add(tenantB, "identity.issued", "{}")
	add(tenantA, "certificate.recorded", `{"certificate_id":"cert-A"}`)
	service := newService(t, log)
	all, err := service.Search(ctx, audit.Query{TenantID: tenantA})
	if err != nil || len(all) != 3 {
		t.Fatalf("full history length %d: %v", len(all), err)
	}
	q := audit.Query{TenantID: tenantA, AnyEventIDs: map[string]struct{}{origin: {}, neighbor: {}}, FullChainHashes: true}
	check := func(want ...uint64) {
		t.Helper()
		records, err := service.Search(ctx, q)
		if err != nil || len(records) != len(want) {
			t.Fatalf("got %d results (%v), want sequences %v", len(records), err, want)
		}
		for i, r := range records {
			source := all[want[i]-1]
			if r.TenantID != tenantA || r.Sequence != want[i] || r.ID != source.ID || r.Hash == "" || r.Hash != source.Hash {
				t.Fatalf("wrong full-chain reference at position %d", i)
			}
		}
	}
	if !q.ContentFiltered() {
		t.Fatal("an event ID selection must be treated as a content filter")
	}
	check(1)
	q.ContainsAny = []string{"cert-A"}
	check(1, 3)
	q.AfterSequence = 1
	check(3)
	q.AfterSequence = 0
	q.Types = []string{"certificate.recorded"}
	check(3)
	q.Types = nil
	q.Contains = "missing"
	check()
}
