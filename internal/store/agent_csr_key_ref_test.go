// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// C0543, M0067: a host CSR's issuance key names its job by the tenant's keyed
// reference. Every matcher accepts the legacy raw-row shape too, by whole
// segment.

func TestAgentCSRKeyShapesMatchByWholeSegment(t *testing.T) {
	const digest = "0123456789abcdef"
	for _, job := range []int64{1, 12, 123, 4_000_000} {
		v2, ok := store.AgentCSRKey(tenantA, job, 0, digest)
		if !ok {
			t.Fatalf("job %d: no reference key", job)
		}
		if strings.Contains(v2, ":"+strconv.FormatInt(job, 10)+":") {
			t.Fatalf("job %d: the raw row ID is in %q", job, v2)
		}
		if !strings.HasPrefix(v2, "agentcsr:v2:") {
			t.Fatalf("unexpected key shape %q", v2)
		}
		legacy := store.AgentCSRLegacyKey(job, 0, digest)
		for _, key := range []string{v2, legacy, v2 + ":external-ca:ca-1", legacy + ":external-ca:ca-1"} {
			if !store.AgentCSRKeyMatches(tenantA, key, job, 0) {
				t.Fatalf("%q does not match its job", key)
			}
			if store.AgentCSRKeyMatches(tenantA, key, job, 1) {
				t.Fatalf("%q matches another slot", key)
			}
			if store.AgentCSRKeyMatches(tenantA, key, job+1, 0) || store.AgentCSRKeyMatches(tenantA, key, job*10, 0) {
				t.Fatalf("%q matches another job", key)
			}
			if got, ok := store.AgentCSRJobID(tenantA, key); !ok || got != job {
				t.Fatalf("%q resolves to %d, %v", key, got, ok)
			}
		}
		if store.AgentCSRKeyMatches(tenantB, v2, job, 0) {
			t.Fatalf("job %d: another tenant's key matched", job)
		}
	}
	// A reference's digits are never a prefix match for another reference.
	ref := store.AgentCSRRefText(tenantA, 77)
	if ref == "" {
		t.Fatal("no reference")
	}
	longer := "agentcsr:v2:" + ref + "9:0:" + digest
	if store.AgentCSRKeyMatches(tenantA, longer, 77, 0) {
		t.Fatal("a longer number that begins with the reference matched")
	}
	// Nothing that is not an agent CSR key matches, and wildcards are text.
	for _, key := range []string{"", "issue:77", "agentcsr:", "agentcsr:v2:", "agentcsr:v2:%:0:x", "agentcsr:%:0:x", "agentcsr:77", "agentcsr:v2:5:0:x"} {
		if store.AgentCSRKeyMatches(tenantA, key, 77, 0) {
			t.Fatalf("%q matched", key)
		}
		if _, ok := store.AgentCSRJobID(tenantA, key); ok && key != "agentcsr:77" {
			t.Fatalf("%q resolved to a job", key)
		}
	}
}

func TestAgentCSRKeyShapeIsStrict(t *testing.T) {
	v2, _ := store.AgentCSRKey(tenantA, 9, 0, "0123456789abcdef")
	if legacy, ref := store.AgentCSRKeyShape(v2); legacy || !ref {
		t.Fatalf("reference key shape = legacy %v ref %v", legacy, ref)
	}
	if legacy, ref := store.AgentCSRKeyShape(store.AgentCSRLegacyKey(9, 0, "0123456789abcdef")); !legacy || ref {
		t.Fatalf("legacy key shape = legacy %v ref %v", legacy, ref)
	}
	// A raw-sized number in the reference position, or a reference-sized
	// number in the raw position, is neither shape.
	for _, key := range []string{"agentcsr:v2:9:0:d", "agentcsr:5000000000000000:0:d", "agentcsr:v2:x:0:d", "issue:1", ""} {
		if legacy, ref := store.AgentCSRKeyShape(key); legacy || ref {
			t.Fatalf("%q has shape legacy %v ref %v", key, legacy, ref)
		}
	}
}

// Two tenants' keys for the same rows differ, show neither the row nor the
// order nor the distance between rows. Enough pairs are sampled that an
// order-preserving mapping cannot pass by chance under a random key.
func TestAgentCSRKeysRevealNeitherRowNorOrderNorDistance(t *testing.T) {
	pairs := [][2]int64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	for i := int64(0); i < 60; i++ {
		pairs = append(pairs, [2]int64{20 + i, 1_000 + 37*i})
	}
	inversions := 0
	for _, p := range pairs {
		lo, hi := p[0], p[1]
		var refs [2][2]int64
		for ti, tenant := range []string{tenantA, tenantB} {
			for ji, job := range []int64{lo, hi} {
				key, ok := store.AgentCSRKey(tenant, job, 0, "0123456789abcdef")
				if !ok {
					t.Fatalf("no key for %d", job)
				}
				if strings.Contains(key, strconv.FormatInt(job, 10)+":") && !strings.Contains(key, "v2:") {
					t.Fatalf("raw row in %q", key)
				}
				ref, err := strconv.ParseInt(strings.Split(key, ":")[2], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				refs[ti][ji] = ref
				if ref == job {
					t.Fatalf("the reference is the row %d", job)
				}
			}
			if d := refs[ti][1] - refs[ti][0]; d == hi-lo || d == lo-hi {
				t.Fatalf("the distance between %d and %d shows through", lo, hi)
			}
			if refs[ti][1] < refs[ti][0] {
				inversions++
			}
		}
		if refs[0][0] == refs[1][0] || refs[0][1] == refs[1][1] {
			t.Fatalf("two tenants share a key part for %d or %d", lo, hi)
		}
	}
	if inversions == 0 {
		t.Fatal("every reference pair keeps the order of the rows")
	}
}

// Both key shapes select the same job's certificates from every SQL matcher.
func TestAgentCSRKeySQLMatchersAcceptBothShapes(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "22000000-0000-4000-8000-000000000101"
	const identityID = "22000000-0000-4000-8000-000000000102"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "csr key refs"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID,
		Name: "csr.example.test", Kind: store.KindX509Certificate, Status: "issued", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"identity_id":%q,"target_id":"t-1"}`, identityID)
	jobs := map[string]int64{}
	for _, name := range []string{"legacy", "ref", "other", "led"} {
		// A step of a run that a person leads is a host job of its own kind.
		role := "host"
		if name == "led" {
			role = store.LedHostAgentRole
		}
		var id int64
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role) VALUES($1,'endpoint.renew',$2,$3,$4) RETURNING id`,
				tenantA, []byte(payload), "csr-ref-"+name, role).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		jobs[name] = id
	}
	const digest = "0123456789abcdef"
	keys := map[string]string{"legacy": store.AgentCSRLegacyKey(jobs["legacy"], 0, digest)}
	keys["ref"], _ = store.AgentCSRKey(tenantA, jobs["ref"], 0, digest)
	keys["led"], _ = store.AgentCSRKey(tenantA, jobs["led"], 0, digest)
	// Another tenant's reference for a job of this tenant names no job here.
	keys["other"], _ = store.AgentCSRKey(tenantB, jobs["other"], 0, digest)
	certs := map[string]store.Certificate{}
	for name, key := range keys {
		cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &[]string{ownerID}[0],
			Subject: "CN=csr.example.test", Fingerprint: "csr-ref-cert-" + name, IssuanceIdempotencyKey: key,
			Status: "active", Source: "issued", CreatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		certs[name] = cert
	}
	got, err := s.IdentityRevocationCertificates(ctx, tenantA, identityID, 101)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, c := range got {
		have[c.Fingerprint] = true
	}
	if !have["csr-ref-cert-legacy"] || !have["csr-ref-cert-ref"] || !have["csr-ref-cert-led"] || have["csr-ref-cert-other"] {
		t.Fatalf("revocation candidates = %v, want the legacy, the reference and the led certificates and not another tenant's reference", have)
	}
	if ok, err := s.IdentityOwnsCertificateFingerprint(ctx, tenantA, identityID, "csr-ref-cert-ref"); err != nil || !ok {
		t.Fatalf("identity does not own the reference-keyed certificate: %v %v", ok, err)
	}
	if bound, err := s.CertificateBoundToAnotherIdentity(ctx, tenantA, "22000000-0000-4000-8000-0000000001ff", "csr-ref-cert-ref"); err != nil || !bound {
		t.Fatalf("reference-keyed certificate is not bound to its job's identity: %v %v", bound, err)
	}
	bindings, err := s.CertificateIdentityBindings(ctx, tenantA, []string{certs["legacy"].ID, certs["ref"].ID, certs["led"].ID, certs["other"].ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings[certs["legacy"].ID]) != 1 || len(bindings[certs["ref"].ID]) != 1 || len(bindings[certs["led"].ID]) != 1 || len(bindings[certs["other"].ID]) != 0 {
		t.Fatalf("bindings = %v", bindings)
	}
	// A page knows the keys and hands their references to the statement itself.
	if facts := wantPageFacts(t, s, tenantA, time.Now()); len(facts.Identities) != 3 {
		t.Fatalf("bindings on the page = %v", facts.Identities)
	}
	for name, job := range map[string]int64{"legacy": jobs["legacy"], "ref": jobs["ref"]} {
		key, found, err := s.AgentJobSignedRequestKey(ctx, tenantA, job)
		if err != nil || !found || key != keys[name] {
			t.Fatalf("%s: signed request key = %q %v %v, want %q", name, key, found, err, keys[name])
		}
		// The same request is not a different CSR; another digest is.
		if other, err := s.AgentJobSignedOtherCSR(ctx, tenantA, job, keys[name], ""); err != nil || other {
			t.Fatalf("%s: same CSR reported as another: %v %v", name, other, err)
		}
		if other, err := s.AgentJobSignedOtherCSR(ctx, tenantA, job, "agentcsr:v2:x:0:ffffffffffffffff", ""); err != nil || !other {
			t.Fatalf("%s: a different CSR was not reported: %v %v", name, other, err)
		}
	}
	if recorded, err := s.AgentCSRKeyRecorded(ctx, tenantA, keys["legacy"]); err != nil || !recorded {
		t.Fatalf("legacy key not found: %v %v", recorded, err)
	}
	if recorded, err := s.AgentCSRKeyRecorded(ctx, tenantA, store.AgentCSRLegacyKey(jobs["other"], 0, digest)); err != nil || recorded {
		t.Fatalf("an unrecorded legacy key was found: %v %v", recorded, err)
	}
	if recorded, err := s.AgentCSRKeyRecorded(ctx, tenantA, "agentcsr:%"); err != nil || recorded {
		t.Fatalf("a wildcard matched: %v %v", recorded, err)
	}
}
