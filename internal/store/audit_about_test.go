// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A selection about one thing resolves, in the caller's tenant only, to the
// identities, certificates and targets that belong to it; another tenant's ID
// answers like an unknown one, and credentials of kind secret are never named.
func TestResolveAuditAboutStaysInTheTenantAndFollowsEvidence(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	ownerID := "21900000-0000-4000-8000-000000000001"
	identityID := "21900000-0000-4000-8000-000000000002"
	secretID := "21900000-0000-4000-8000-000000000003"
	targetID := "21900000-0000-4000-8000-000000000004"
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "about"}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenant, Kind: store.OwnerService, Name: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID, Name: "Site01.web.test", Kind: store.KindX509Certificate, Status: "deployed",
		Attributes: []byte(fmt.Sprintf(`{"deployment_target_id":%q}`, targetID))}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: secretID, TenantID: tenantA, OwnerID: ownerID, Name: "db-password", Kind: store.KindSecret, Status: "active", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	// The same name in another tenant is another object.
	otherIdentity := "21900000-0000-4000-8000-000000000009"
	if err := s.UpsertIdentity(ctx, store.Identity{ID: otherIdentity, TenantID: tenantB, OwnerID: ownerID, Name: "site01.web.test", Kind: store.KindX509Certificate, Status: "deployed", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantB, OwnerID: &ownerID, Subject: "CN=site01.web.test", Fingerprint: "b-fp", Serial: "bbbbbbbbbbbb", Source: "import"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "edge", Type: "nginx"}); err != nil {
		t.Fatal(err)
	}
	// The first certificate names the site in its subject; the renewal names it
	// nowhere and is tied to the identity only by its transition.
	first, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &ownerID, Subject: "CN=site01.web.test", SANs: []string{"site01.web.test"},
		Fingerprint: "a-fp-1", Serial: "aaaaaaaa1111", IssuanceIdempotencyKey: "issue:transition:one", Source: "issued"})
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &ownerID, Subject: "CN=other", Fingerprint: "a-fp-2", Serial: "aaaaaaaa2222",
		IssuanceIdempotencyKey: "renew:transition:two", Source: "issued"})
	if err != nil {
		t.Fatal(err)
	}
	for _, transition := range []struct {
		seq        uint64
		event, key string
	}{{1, "identity.issued", "one"}, {2, "identity.renewing", "two"}} {
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{IdentityID: identityID, Seq: transition.seq, FromState: "requested", ToState: "issued", EventType: transition.event, IdempotencyKey: transition.key, OccurredAt: time.Now()})
		}); err != nil {
			t.Fatal(err)
		}
	}

	byName, err := s.ResolveAuditAbout(ctx, tenantA, "SITE01.web.test")
	if err != nil {
		t.Fatal(err)
	}
	if byName.Matched != store.AboutMatchedName || !reflect.DeepEqual(byName.IdentityIDs, []string{identityID}) || !reflect.DeepEqual(byName.TargetIDs, []string{targetID}) ||
		!reflect.DeepEqual(certificateIDs(byName), sorted(first.ID, renewed.ID)) {
		t.Fatalf("by name = %+v, want the identity, its target and both certificates", byName)
	}
	for _, ask := range []string{identityID, first.ID, first.Fingerprint, first.Serial, "serial=0AAAAAAAA1111", "0A:AA:AA:AA:A1:11:1"} {
		got, err := s.ResolveAuditAbout(ctx, tenantA, ask)
		if err != nil || len(got.IdentityIDs) != 1 || got.IdentityIDs[0] != identityID {
			t.Fatalf("about %q = %+v (%v), want the identity", ask, got, err)
		}
	}
	byIdentity, err := s.ResolveAuditAbout(ctx, tenantA, identityID)
	if err != nil || byIdentity.Matched != store.AboutMatchedIdentity || !reflect.DeepEqual(certificateIDs(byIdentity), sorted(first.ID, renewed.ID)) || len(byIdentity.TargetIDs) != 1 {
		t.Fatalf("by identity = %+v (%v), want its certificates and target", byIdentity, err)
	}
	byCertificate, err := s.ResolveAuditAbout(ctx, tenantA, renewed.ID)
	if err != nil || byCertificate.Matched != store.AboutMatchedCertificate || len(byCertificate.Certificates) != 1 || len(byCertificate.IdentityIDs) != 1 {
		t.Fatalf("by certificate = %+v (%v), want the certificate and its identity", byCertificate, err)
	}

	// Another tenant's identifiers resolve to nothing, as unknown ones do, and
	// the same name there is that tenant's own object.
	for _, ask := range []string{identityID, first.ID, first.Fingerprint, first.Serial, "no-such-name.test"} {
		got, err := s.ResolveAuditAbout(ctx, tenantB, ask)
		if err != nil || !reflect.DeepEqual(got, store.AuditAbout{}) {
			t.Fatalf("tenant B about %q = %+v (%v), want nothing", ask, got, err)
		}
	}
	own, err := s.ResolveAuditAbout(ctx, tenantB, "site01.web.test")
	if err != nil || !reflect.DeepEqual(own.IdentityIDs, []string{otherIdentity}) || len(own.Certificates) != 1 || own.Certificates[0].Fingerprint != "b-fp" {
		t.Fatalf("tenant B own name = %+v (%v)", own, err)
	}

	// A credential of kind secret is not resolved by name or ID.
	for _, ask := range []string{"db-password", secretID} {
		if got, err := s.ResolveAuditAbout(ctx, tenantA, ask); err != nil || !reflect.DeepEqual(got, store.AuditAbout{}) {
			t.Fatalf("about secret %q = %+v (%v), want nothing", ask, got, err)
		}
	}
}

func TestAuditAboutRequiresTenantTargetEvidenceAfterRemoval(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "21900000-0000-4000-8000-000000000030"
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "audit-history"}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenant, Kind: store.OwnerService, Name: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	const targetID = "21900000-0000-4000-8000-000000000034"
	for _, name := range []string{"original", "revised"} {
		if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: name, Type: "nginx"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteDeploymentTarget(ctx, tenantA, targetID); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		tenant, target string
		want           []string
	}{
		{tenantA, targetID, []string{targetID}},
		{tenantB, targetID, nil},
		{tenantA, "unparsed-legacy-target", nil},
		{tenantA, "21900000-0000-4000-8000-000000000035", nil},
	} {
		id := fmt.Sprintf("21900000-0000-4000-8000-%012d", 100+i)
		ident := store.Identity{ID: id, TenantID: tc.tenant, OwnerID: ownerID, Name: fmt.Sprintf("site%d.test", i), Kind: store.KindX509Certificate, Status: "retired",
			Attributes: []byte(fmt.Sprintf(`{"deployment_target_id":%q}`, tc.target))}
		if err := s.UpsertIdentity(ctx, ident); err != nil {
			t.Fatal(err)
		}
		got, err := s.ResolveAuditAbout(ctx, tc.tenant, id)
		if err != nil || got.Matched != store.AboutMatchedIdentity || !slices.Equal(got.TargetIDs, tc.want) || got.TargetsCut {
			t.Fatalf("case %d: got %+v (%v), want only %v", i, got, err, tc.want)
		}
	}
}

// A name with more certificates than a selection follows keeps the newest and
// says that others were left out; the resolution never grows past its limit.
func TestResolveAuditAboutIsBounded(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	ownerID := "21900000-0000-4000-8000-000000000011"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "about"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	total := store.AuditAboutMaxCertificates + 25
	var newest string
	for n := 0; n < total; n++ {
		c, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &ownerID, Subject: "CN=short.lived.test", SANs: []string{"short.lived.test"},
			Fingerprint: fmt.Sprintf("fp-%04d", n), Serial: fmt.Sprintf("%012d", n), Source: "issued"})
		if err != nil {
			t.Fatal(err)
		}
		newest = c.ID
	}
	got, err := s.ResolveAuditAbout(ctx, tenantA, "short.lived.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Certificates) != store.AuditAboutMaxCertificates || !got.CertificatesCut || got.Certificates[0].ID != newest {
		t.Fatalf("resolved %d certificates, cut=%v, first=%q; want %d, cut, the newest %q",
			len(got.Certificates), got.CertificatesCut, got.Certificates[0].ID, store.AuditAboutMaxCertificates, newest)
	}
}

func certificateIDs(a store.AuditAbout) []string {
	var ids []string
	for _, c := range a.Certificates {
		ids = append(ids, c.ID)
	}
	return sorted(ids...)
}

func sorted(ids ...string) []string {
	sort.Strings(ids)
	return ids
}
