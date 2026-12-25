// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// wantPageFacts reads the facts of the tenant's certificates as one page and compares them
// with the answers that other readers give: whether a person has to act with the list that the
// rule filters over the whole estate, and the rest with the function for that fact alone.
func wantPageFacts(t *testing.T, st *store.Store, tenant string, now time.Time) store.CertificateFacts {
	t.Helper()
	ctx := t.Context()
	page := func(order store.CertificateOrder, needsActionAt *time.Time) []store.Certificate {
		t.Helper()
		certs, err := st.SearchOrderedCertificatesPage(ctx, tenant, store.ZeroUUID, nil, 1000, nil, nil, "", order, needsActionAt, "")
		if err != nil {
			t.Fatal(err)
		}
		return certs
	}
	certs := page("", nil)
	facts, err := st.CertificateFacts(ctx, tenant, certs, now)
	if err != nil {
		t.Fatal(err)
	}
	var ids, fingerprints, owners []string
	for _, c := range certs {
		ids, fingerprints = append(ids, c.ID), append(fingerprints, c.Fingerprint)
		if c.OwnerID != nil {
			owners = append(owners, *c.OwnerID)
		}
	}
	listed, onPage := []string{}, []string{}
	for _, c := range page("expires_asc", &now) {
		listed = append(listed, c.ID)
	}
	for id, needs := range facts.NeedsAction {
		if needs {
			onPage = append(onPage, id)
		}
	}
	slices.Sort(listed)
	slices.Sort(onPage)
	if !slices.Equal(listed, onPage) {
		t.Errorf("the page says that %v need a person; the list over the estate says %v", onPage, listed)
	}
	provenance, err := st.ListKubernetesCertificateProvenance(ctx, tenant, fingerprints)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range certs {
		if c.IssuanceEventID == "" && c.IssuanceIdempotencyKey != "" {
			delete(provenance, c.Fingerprint) // the page does not ask: no cluster can have asked for it
		}
	}
	var acceptance map[string]string
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		acceptance, err = st.OwnerAcceptanceTx(ctx, tx, tenant, owners)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	bindings, bindingsErr := st.CertificateIdentityBindings(ctx, tenant, ids)
	pending, pendingErr := st.PendingCertificateRevocationFingerprints(ctx, tenant, fingerprints)
	clients, clientsErr := st.ClientRenewalProtocols(ctx, tenant, certs)
	for _, fact := range []struct {
		name         string
		page, single any
		err          error
	}{
		{"identities", facts.Identities, bindings, bindingsErr},
		{"pending revocations", facts.RevocationPending, pending, pendingErr},
		{"client renewal", facts.ClientRenewal, clients, clientsErr},
		{"cluster provenance", facts.Provenance, provenance, nil},
		{"owner acceptance", facts.OwnerAcceptance, acceptance, nil},
	} {
		if fact.err != nil {
			t.Fatalf("%s: %v", fact.name, fact.err)
		}
		if reflect.ValueOf(fact.page).Len()+reflect.ValueOf(fact.single).Len() > 0 && !reflect.DeepEqual(fact.page, fact.single) {
			t.Errorf("%s of the page = %v; asked alone %v", fact.name, fact.page, fact.single)
		}
	}
	return facts
}

// One page with a certificate of every kind, in an estate with more than the page.
func TestCertificateFactsOfAMixedPage(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const (
		person   = "0f0f0f0f-0000-4000-8000-000000000001"
		service  = "0f0f0f0f-0000-4000-8000-000000000002"
		identity = "0f0f0f0f-0000-4000-8000-00000000010%d"
	)
	for _, tenant := range []string{tenantA, tenantB} {
		for _, owner := range []store.Owner{{ID: person, Kind: store.OwnerUser, Name: "Robin"}, {ID: service, Kind: store.OwnerService, Name: "web"}} {
			owner.TenantID = tenant
			if err := s.UpsertOwner(ctx, owner); err != nil {
				t.Fatal(err)
			}
		}
	}
	for n, status := range []string{"deployed", "renewal_failed", "deployed", "revoked", "issued"} {
		if err := s.UpsertIdentity(ctx, store.Identity{ID: fmt.Sprintf(identity, n), TenantID: tenantA, OwnerID: person, Name: fmt.Sprintf("site%d.test", n), Kind: store.KindX509Certificate, Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	day := 24 * time.Hour
	ids := map[string]string{}
	add := func(tenant, label, source, key, status, owner string, begin, end time.Duration, sans ...string) {
		t.Helper()
		start, stop := now.Add(begin), now.Add(end)
		c := store.Certificate{TenantID: tenant, Subject: "CN=" + label, SANs: sans, Fingerprint: "facts-" + label, IssuanceIdempotencyKey: key,
			Source: source, NotBefore: &start, NotAfter: &stop, CreatedAt: now}
		if owner != "" {
			c.OwnerID = &owner
		}
		got, err := s.UpsertCertificate(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE certificates SET status = $3 WHERE tenant_id = $1 AND id = $2`, tenant, got.ID, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if tenant == tenantA {
			ids[label] = got.ID
		}
	}
	add(tenantA, "delivered", "external", "issue:transition:one", "active", service, -80*day, 10*day, "elsewhere.test") // in service by its receipt
	add(tenantA, "failed", "issued", "issue:transition:two", "active", person, -80*day, 10*day, "site1.test")           // in service by owner and name, its renewal failed
	add(tenantA, "renewing", "issued", "issue:transition:three", "active", person, -80*day, 10*day, "other.test", "site2.test")
	add(tenantA, "not-in-service", "issued", "issue:transition:four", "active", person, -80*day, 10*day, "site3.test", "site4.test")
	add(tenantA, "other-owner", "issued", "issue:transition:five", "active", service, -80*day, 10*day, "site0.test")
	add(tenantA, "scan", "discovery", "", "active", "", -300*day, 20*day, "scan.test")
	add(tenantA, "scan-later", "discovery", "", "active", "", -300*day, 90*day, "scan-later.test")
	add(tenantA, "ended", "import", "", "active", "", -300*day, -day, "ended.test")
	add(tenantA, "replaced", "issued", "issue:transition:six", "superseded", person, -100*day, -day, "site2.test")
	add(tenantA, "gone", "discovery", "", store.CertificateNotFound, "", -300*day, 20*day, "gone.test")
	add(tenantA, "job", "attested", "attested-svid:x", "active", "", -time.Hour, time.Hour, "job.test")
	// The other tenant has the same names, and a receipt that says more.
	add(tenantB, "scan", "issued", "issue:transition:one", "active", person, -80*day, 20*day, "scan.test")
	if err := s.UpsertIdentity(ctx, store.Identity{ID: fmt.Sprintf(identity, 0), TenantID: tenantB, OwnerID: person, Name: "scan.test", Kind: store.KindX509Certificate, Status: "deployed"}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO connector_delivery_receipts (id,tenant_id,identity_id,destination,connector,target,fingerprint,status,idempotency_key,created_at,updated_at) VALUES (gen_random_uuid(),$1,$2,'connector.deploy','nginx','one','facts-delivered','verified','facts-1',now(),now())`, []any{tenantA, fmt.Sprintf(identity, 0)}},
		{`INSERT INTO connector_delivery_receipts (id,tenant_id,identity_id,destination,connector,target,fingerprint,status,idempotency_key,created_at,updated_at) VALUES (gen_random_uuid(),$1,$2,'connector.deploy','nginx','two','facts-scan','failed','facts-2',now(),now())`, []any{tenantA, fmt.Sprintf(identity, 0)}},
		{`INSERT INTO connector_delivery_receipts (id,tenant_id,identity_id,destination,connector,target,fingerprint,status,idempotency_key,created_at,updated_at) VALUES (gen_random_uuid(),$1,$2,'connector.deploy','nginx','three','facts-scan','verified','facts-3',now(),now())`, []any{tenantB, fmt.Sprintf(identity, 0)}},
		{`UPDATE certificates SET replaces_id = $2 WHERE tenant_id = $1 AND fingerprint = 'facts-renewing'`, []any{tenantA, ids["replaced"]}},
	} {
		if err := s.WithTenant(ctx, statement.args[0].(string), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement.sql, statement.args...)
			return err
		}); err != nil {
			t.Fatalf("%.90s: %v", statement.sql, err)
		}
	}
	// Two scans listed the certificate that no scan finds any more; the second one, elsewhere.
	const source, run = "0f0f0f0f-0000-4000-8000-000000000201", "0f0f0f0f-0000-4000-8000-000000000202"
	seen := now.Add(-2 * day)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_sources (tenant_id, id, kind, name, created_at, updated_at) VALUES ($1, $2, 'network', 'racks', now(), now())`, tenantA, source); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_runs (tenant_id, id, source_id, status, created_at) VALUES ($1, $2, $3, 'succeeded', now())`, tenantA, run, source); err != nil {
			return err
		}
		for n, place := range []string{"192.0.2.1:443", "192.0.2.2:443"} {
			if _, err := tx.Exec(ctx, `INSERT INTO discovery_findings (tenant_id, id, source_id, run_id, kind, ref, provenance, fingerprint, risk_score, metadata, discovered_at, last_seen_at)
				VALUES ($1, gen_random_uuid(), $2, $3, 'x509_certificate', $4, 'test', 'facts-gone', 0, '{}', $5, $5)`, tenantA, source, run, place, seen.Add(time.Duration(n-1)*day)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	facts := wantPageFacts(t, s, tenantA, now)
	if got := facts.LastSeen["facts-gone"]; got.Place != "192.0.2.2:443" || !got.At.Equal(seen) || len(facts.LastSeen) != 1 {
		t.Errorf("last seen %v; want the second place", facts.LastSeen)
	}
	for label, want := range map[string]bool{"delivered": false, "failed": true, "renewing": false, "not-in-service": true, "other-owner": true, "scan": true, "scan-later": false, "ended": true} {
		if got, ok := facts.NeedsAction[ids[label]]; !ok || got != want {
			t.Errorf("%s needs a person = %t (answered %t); want %t", label, got, ok, want)
		}
	}
	if _, ok := facts.NeedsAction[ids["job"]]; ok {
		t.Error("a certificate that is meant to end was asked about")
	}
	if facts.ReplacedBy[ids["replaced"]] != ids["renewing"] || facts.OwnerAcceptance[person] != "not_asked" || len(facts.OwnerAcceptance) != 1 {
		t.Errorf("replaced by %v, owners %v", facts.ReplacedBy, facts.OwnerAcceptance)
	}
	if got := facts.Identities[ids["delivered"]]; !slices.Equal(got, []string{fmt.Sprintf(identity, 0)}) {
		t.Errorf("the delivered certificate belongs to %v", got)
	}
	wantPageFacts(t, s, tenantB, now)
}

// A page costs two round trips, whatever it shows: the certificates, then everything about them.
func TestInventoryPageIsTwoRoundTrips(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "est", name: "est.test", key: "protocol-issue:est:1", protocol: "est", start: now.Add(-time.Hour)})
	f.add(renewalCert{label: "found", name: "found.test", source: "discovery", start: now.Add(-time.Hour)})
	tracer := &setupTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 2 { // the second time every statement is prepared
		tracer.take()
		certs, err := s.SearchOrderedCertificatesPage(t.Context(), tenantA, store.ZeroUUID, nil, 100, nil, nil, "", "", nil, "")
		if err != nil || len(certs) != 2 {
			t.Fatalf("page of %d, %v", len(certs), err)
		}
		if _, err := s.CertificateFacts(t.Context(), tenantA, certs, now); err != nil {
			t.Fatal(err)
		}
		if sent := tracer.take(); !slices.Equal(sent, []string{"[batch]", "[batch]"}) {
			t.Fatalf("one page sent %d messages: %s", len(sent), strings.Join(sent, "\n"))
		}
	}
	if held := s.SystemPool().Stat().AcquiredConns(); held != 0 {
		t.Fatalf("%d connections are still checked out", held)
	}
}

// A page shows the answer of the needs-action rule, so the answer for one certificate has to be
// the answer of the list that the same rule filters.
func TestCertificatesNeedingActionAgreesWithTheList(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	// An EST client that renewed a moment ago, and one that has not asked again although the end
	// of its certificate is near.
	fresh := f.add(renewalCert{label: "fresh", name: "fresh.test", key: "protocol-issue:est:fresh", protocol: "est", start: now.Add(-time.Hour), life: 72 * time.Hour})
	late := f.add(renewalCert{label: "late", name: "late.test", key: "protocol-issue:est:late", protocol: "est", start: now.Add(-60 * time.Hour), life: 72 * time.Hour})

	got := wantPageFacts(t, f.st, tenantA, now).NeedsAction
	if got[fresh] || !got[late] {
		t.Fatalf("needs action = %v; want only the late certificate", got)
	}
	listed := f.needingAction(tenantA, now)
	if len(listed) != 1 || listed[0] != "late" {
		t.Fatalf("the list names %v; want only late", listed)
	}

	// Somebody recorded a certificate without its dates. The page that lists it still answers.
	const undated = "0d0d0d0d-0000-4000-8000-0000000000bb"
	if err := f.st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyCertificateRecordedTx(t.Context(), tx, store.Certificate{ID: undated, TenantID: tenantA,
			Subject: "CN=undated.test", Fingerprint: fmt.Sprintf("%064x", 998), Serial: "998", Source: "import", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if got := wantPageFacts(t, f.st, tenantA, now).NeedsAction; got[undated] || !got[late] {
		t.Fatalf("needs action with an undated certificate = %v; want only the late one", got)
	}
}

func TestCertificateSuccessorsFollowsReplacesID(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	old := f.add(renewalCert{label: "old", name: "dev.test", key: "protocol-issue:est:1", protocol: "est", start: now.Add(-2 * time.Hour)})
	notAfter := now.Add(70 * time.Hour)
	start := now.Add(-time.Hour)
	next := "0c0c0c0c-0000-4000-8000-0000000000aa"
	ctx := t.Context()
	if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID: next, TenantID: tenantA, Subject: "dev.test", SANs: []string{"dev.test"}, Fingerprint: fmt.Sprintf("%064x", 999), Serial: "999",
			EnrollmentProtocol: "est", Source: "protocol:est", IssuanceIdempotencyKey: "protocol-issue:est:2", ReplacesID: &old,
			NotBefore: &start, NotAfter: &notAfter, CreatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	got := wantPageFacts(t, f.st, tenantA, now).ReplacedBy
	if got[old] != next || got[next] != "" {
		t.Fatalf("successors = %v; want %s replaced by %s", got, old, next)
	}
	f.wantStatus("old", "superseded")
}

func TestIssuedByTrstctlCoversEnrollments(t *testing.T) {
	for name, c := range map[string]store.Certificate{
		"enrollment": {EnrollmentProtocol: "est", IssuanceIdempotencyKey: "protocol-issue:est:x"},
		"lifecycle":  {IssuanceEventID: "e"},
	} {
		if !c.IssuedByTrstctl() {
			t.Errorf("%s: trstctl issued it", name)
		}
	}
	if (store.Certificate{Source: "discovery:scan"}).IssuedByTrstctl() {
		t.Error("a discovered certificate is not issued by trstctl")
	}
}

// One question of a page that fails is an error, not half an answer, and no session stays in
// its transaction.
func TestCertificateFactsFailTogether(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	if _, err := s.CertificateFacts(t.Context(), tenantA, []store.Certificate{{ID: "no id", Fingerprint: "none", Status: "active"}}, time.Now()); err == nil {
		t.Fatal("a page with an id that is none was answered")
	}
	noSessionInTransaction(t, s)
	facts, err := s.CertificateFacts(t.Context(), tenantA, []store.Certificate{{ID: store.ZeroUUID, Fingerprint: "none", Status: "active"}}, time.Now())
	if err != nil || len(facts.NeedsAction) != 0 {
		t.Fatalf("a certificate that is not recorded: %v, %v", facts.NeedsAction, err)
	}
}
