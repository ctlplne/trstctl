// SPDX-License-Identifier: BUSL-1.1

package audit_test

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
)

// A selection about one thing finds the records that name it only by an
// identifier, not those of another thing, and one that resolved to nothing
// selects nothing.
func TestAboutSelectsRecordsByResolvedIdentifiers(t *testing.T) {
	ctx := t.Context()
	log := openLog(t)
	add := func(tenant, typ, data string) {
		t.Helper()
		if _, err := log.Append(ctx, events.Event{Type: typ, TenantID: tenant, Data: []byte(data)}); err != nil {
			t.Fatal(err)
		}
	}
	add(tenantA, "identity.created", `{"id":"ident-one","name":"Site01.web.test"}`)
	add(tenantA, "identity.renewing", `{"identity_id":"IDENT-ONE"}`)
	add(tenantA, "certificate.revocation.batch.applied", `{"items":[{"certificate_id":"cert-one"}]}`)
	add(tenantA, "identity.renewing", `{"identity_id":"ident-two"}`)
	add(tenantB, "identity.renewing", `{"identity_id":"ident-one"}`)
	svc := newService(t, log)

	about := audit.NewAbout("site01.web.test", "name", "site01.web.test", []string{"IDENT-ONE", "cert-one", "cert-one"}, nil)
	got, err := svc.Search(ctx, audit.Query{TenantID: tenantA, About: about})
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, r := range got {
		if r.TenantID != tenantA {
			t.Fatal("another tenant's record was selected")
		}
		types = append(types, fmt.Sprintf("%d:%s", r.Sequence, r.Type))
	}
	if want := "[1:identity.created 2:identity.renewing 3:certificate.revocation.batch.applied]"; fmt.Sprint(types) != want {
		t.Fatalf("selected %v, want %s", types, want)
	}
	if about.IdentifierCount != 2 || about.Identifiers[0] != "cert-one" {
		t.Fatalf("statement = %+v, want two sorted identifiers", about)
	}

	nothing := audit.NewAbout("unknown.test", "none", "", nil, nil)
	if got, err = svc.Search(ctx, audit.Query{TenantID: tenantA, About: nothing}); err != nil || len(got) != 0 {
		t.Fatalf("a selection that resolved to nothing returned %d records (%v)", len(got), err)
	}
}

// The signed bundle states the selection, verifies offline, an older bundle
// without one still verifies, and a statement that was changed is refused.
func TestAboutIsStatedInTheSignedBundle(t *testing.T) {
	ctx := t.Context()
	log := openLog(t)
	if _, err := log.Append(ctx, events.Event{Type: "identity.renewing", TenantID: tenantA, Data: []byte(`{"identity_id":"ident-one"}`)}); err != nil {
		t.Fatal(err)
	}
	svc := newService(t, log)

	about := audit.NewAbout("site01.web.test", "name", "site01.web.test", []string{"ident-one"}, []string{"certificates"})
	signed, err := svc.Export(ctx, audit.Query{TenantID: tenantA, About: about})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := audit.VerifyBundle(signed, svc.VerificationKeys())
	if err != nil {
		t.Fatalf("bundle with a selection does not verify: %v", err)
	}
	stated := bundle.Query.About
	if stated == nil || stated.Asked != "site01.web.test" || stated.Rule != audit.AboutRule || len(stated.Identifiers) != 1 ||
		stated.IdentifierCount != 1 || stated.IdentifiersDigest != about.IdentifiersDigest || len(stated.Cut) != 1 || bundle.Count != 1 {
		t.Fatalf("signed statement = %+v", stated)
	}

	plain, err := svc.Export(ctx, audit.Query{TenantID: tenantA})
	if err != nil {
		t.Fatal(err)
	}
	older, err := audit.VerifyBundle(plain, svc.VerificationKeys())
	if err != nil || older.Query.About != nil {
		t.Fatalf("bundle without a selection: %v, %+v", err, older.Query.About)
	}

	forged := *about
	forged.IdentifiersDigest = strings.Repeat("0", 64)
	signedForgery, err := svc.Export(ctx, audit.Query{TenantID: tenantA, About: &forged})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.VerifyBundle(signedForgery, svc.VerificationKeys()); err == nil {
		t.Fatal("a statement whose digest does not match its identifiers verified")
	}
}

// Many identifiers are stated by count and digest, so a bundle stays small.
func TestAboutStatesALargeSetByCountAndDigest(t *testing.T) {
	var ids []string
	for i := 0; i < audit.MaxListedAboutIdentifiers+1; i++ {
		ids = append(ids, fmt.Sprintf("cert-%04d", i))
	}
	about := audit.NewAbout("many.test", "name", "many.test", ids, nil)
	if about.Identifiers != nil || about.IdentifierCount != len(ids) || len(about.IdentifiersDigest) != 64 {
		t.Fatalf("statement = %+v, want count and digest without the list", about)
	}
}
