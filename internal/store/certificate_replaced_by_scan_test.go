// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// scanLab runs scans of one tenant against its inventory: the readings of a run are recorded as
// the projection records them, and the run's result is applied.
type scanLab struct {
	t     *testing.T
	st    *store.Store
	clock time.Time
	seq   int64
	runs  int
}

const (
	scanLabSource = "0c0c0c0c-0000-4000-8000-000000000001"
	scanLabOther  = "0c0c0c0c-0000-4000-8000-000000000002"
	scanLabAgent  = "0c0c0c0c-0000-4000-8000-000000000003"
)

func newScanLab(t *testing.T) *scanLab {
	t.Helper()
	lab := &scanLab{t: t, st: newStore(t), clock: time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)}
	lab.exec(`INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at)
		SELECT ('0c0c0c0c-0000-4000-8000-00000000000' || n)::uuid, $1, CASE WHEN n = 3 THEN 'filesystem' ELSE 'network' END, 'source-' || n, now(), now() FROM generate_series(1, 3) n`, tenantA)
	return lab
}

func (l *scanLab) exec(sql string, args ...any) {
	l.t.Helper()
	if err := l.st.WithTenant(l.t.Context(), tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(l.t.Context(), sql, args...)
		return err
	}); err != nil {
		l.t.Fatalf("%.80s: %v", sql, err)
	}
}

func labFingerprint(name string) string { return strings.Repeat(name[:1], 63) + "0" }

// certificate records a certificate that a scan found, with an owner if ownerID is not empty.
func (l *scanLab) certificate(name, ownerID string) {
	l.t.Helper()
	var owner any
	if ownerID != "" {
		owner = ownerID
	}
	l.exec(`INSERT INTO certificates (tenant_id, id, owner_id, subject, sans, fingerprint, source, status, issuance_idempotency_key, deployment_location, not_before, not_after)
		VALUES ($1, gen_random_uuid(), $2, $3, ARRAY['intranet.example.test'], $4, 'discovery:network', 'active', '', '203.0.113.5:443', now() - interval '500 days', now() + interval '10 days')`,
		tenantA, owner, "CN="+name, labFingerprint(name))
}

// scan lets a source read the places, one hour after the last scan, and applies the result.
func (l *scanLab) scan(source, status string, readings map[string]string) store.CertificatePresence {
	l.t.Helper()
	ctx := l.t.Context()
	l.clock = l.clock.Add(time.Hour)
	l.runs++
	run := fmt.Sprintf("0c0c0c0c-0000-4000-8000-0000000001%02d", l.runs)
	l.exec(`INSERT INTO discovery_runs (id, tenant_id, source_id, status, created_at, completed_at, target_results) VALUES ($1, $2, $3, $4, $5, $5, '[]')`,
		run, tenantA, source, status, l.clock)
	var presence store.CertificatePresence
	if err := l.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) (err error) {
		for place, name := range readings {
			provenance := "network-relay:office:" + place
			if source == scanLabAgent {
				provenance = "agent:web-1:" + place
			}
			l.seq++
			if err := l.st.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{
				ID: googleuuid.NewSHA1(googleuuid.Nil, []byte(source+place+name)).String(), RecordedID: googleuuid.NewString(), TenantID: tenantA, RunID: run, SourceID: source,
				Kind: "x509_certificate", Ref: place, Provenance: provenance, Fingerprint: labFingerprint(name), Metadata: []byte(`{}`),
				DiscoveredAt: l.clock, ProjectionEventSequence: l.seq,
			}); err != nil {
				return err
			}
		}
		if presence, err = l.st.CertificatePresenceAfterRunTx(ctx, tx, tenantA, run); err != nil {
			return err
		}
		return l.st.ApplyCertificatePresenceTx(ctx, tx, tenantA, presence.NotFound, presence.Replaced, presence.InUse, presence.ReplacedByScan, l.clock)
	}); err != nil {
		l.t.Fatal(err)
	}
	return presence
}

func (l *scanLab) get(name string) store.Certificate {
	l.t.Helper()
	c, err := l.st.GetCertificateByFingerprint(l.t.Context(), tenantA, labFingerprint(name))
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *scanLab) wantStatus(name, want, why string) {
	l.t.Helper()
	if got := l.get(name).Status; got != want {
		l.t.Errorf("%s: certificate %s is %s, want %s", why, name, got, want)
	}
}

// Somebody replaces the certificate at an address by hand. The next scan reads the new one there, even
// though another target of the same run fails and the run ends partial. The old record then says where
// and when it was replaced, and the new certificate carries the old owner as a proposal only.
func TestScanReadingAnotherCertificateAtAnAddressReplacesTheOldOne(t *testing.T) {
	lab := newScanLab(t)
	const address = "203.0.113.5:443"
	owner, err := lab.st.CreateOwner(t.Context(), store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "legacy-infrastructure"})
	if err != nil {
		t.Fatal(err)
	}
	lab.certificate("a-old", owner.ID)
	lab.certificate("b-new", "")
	lab.certificate("c-elsewhere", "")
	lab.scan(scanLabSource, "succeeded", map[string]string{address: "a-old", "203.0.113.6:443": "c-elsewhere"})
	presence := lab.scan(scanLabSource, "partial", map[string]string{address: "b-new", "203.0.113.6:443": "c-elsewhere"})
	want := store.CertificateReplacedByScan{Fingerprint: labFingerprint("a-old"), Address: address, By: labFingerprint("b-new")}
	if !slices.Equal(presence.ReplacedByScan, []store.CertificateReplacedByScan{want}) {
		t.Fatalf("replaced by scan %+v, want only %+v (the certificate the run listed again stays)", presence.ReplacedByScan, want)
	}
	old, replacement := lab.get("a-old"), lab.get("b-new")
	if old.Status != "superseded" || old.ReplacedAtAddress != address || old.ReplacedByFingerprint != labFingerprint("b-new") || old.ReplacedAt == nil || !old.ReplacedAt.Equal(lab.clock) {
		t.Fatalf("old certificate %+v; want superseded and replaced at %s", old, address)
	}
	if replacement.OwnerID != nil || replacement.ProposedOwnerID == nil || *replacement.ProposedOwnerID != owner.ID {
		t.Fatalf("new certificate %+v; want no owner and the old owner proposed", replacement)
	}
	facts, err := lab.st.CertificateFacts(t.Context(), tenantA, []store.Certificate{old, replacement}, time.Now())
	if err != nil || facts.ReplacedBy[old.ID] != replacement.ID || len(facts.ReplacedBy) != 1 {
		t.Fatalf("successors %v, %v; want the new certificate after the old one", facts.ReplacedBy, err)
	}
	// Assigning an owner, however it is done, ends the proposal.
	if err := lab.st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return lab.st.ApplyOwnershipAssignmentTx(t.Context(), tx, store.OwnershipAssignment{TenantID: tenantA, InventoryID: "certificate/" + replacement.ID,
			Source: "certificate", OwnerID: owner.ID, AssignedAt: lab.clock, SourceEventID: "0c0c0c0c-0000-4000-8000-0000000000e1", LastEventSeq: 5})
	}); err != nil {
		t.Fatal(err)
	}
	if assigned := lab.get("b-new"); assigned.ProposedOwnerID != nil || assigned.OwnerID == nil || *assigned.OwnerID != owner.ID {
		t.Fatalf("after the assignment: %+v; want the owner set and no proposal", assigned)
	}
	lab.wantStatus("c-elsewhere", "active", "a certificate that the run read again")
}

// One certificate serves several places. It is replaced when no place shows it any more, not when
// the first of them shows another one.
func TestCertificateStaysWhileAnyPlaceShowsIt(t *testing.T) {
	lab := newScanLab(t)
	for _, name := range []string{"d-wildcard", "e-new", "f-shared", "9-next"} {
		lab.certificate(name, "")
	}
	lab.scan(scanLabSource, "succeeded", map[string]string{"203.0.113.1:443": "d-wildcard", "203.0.113.2:443": "d-wildcard", "203.0.113.3:443": "d-wildcard"})
	lab.scan(scanLabSource, "partial", map[string]string{"203.0.113.1:443": "e-new"})
	lab.wantStatus("d-wildcard", "active", "two of three servers were out of reach")
	lab.scan(scanLabSource, "partial", map[string]string{"203.0.113.2:443": "e-new"})
	lab.wantStatus("d-wildcard", "active", "one of three servers still has it")
	lab.scan(scanLabSource, "partial", map[string]string{"203.0.113.3:443": "e-new"})
	lab.wantStatus("d-wildcard", "superseded", "every server shows the new one")

	// Two sources read the same address of the same network: the newer reading counts for both. A
	// copy in a file is a place of its own.
	lab.scan(scanLabOther, "succeeded", map[string]string{"203.0.113.7:443": "f-shared"})
	lab.scan(scanLabAgent, "succeeded", map[string]string{"/etc/ssl/site.pem": "f-shared"})
	lab.scan(scanLabSource, "succeeded", map[string]string{"203.0.113.7:443": "f-shared"})
	lab.scan(scanLabSource, "succeeded", map[string]string{"203.0.113.7:443": "9-next"})
	lab.wantStatus("f-shared", "active", "a file on a host still holds it")
	lab.scan(scanLabAgent, "succeeded", map[string]string{"/etc/ssl/site.pem": "9-next"})
	lab.scan(scanLabSource, "succeeded", map[string]string{"203.0.113.7:443": "9-next"})
	lab.wantStatus("f-shared", "superseded", "neither the address nor the file shows it")
}

// Behind one address a forgotten server can still present the old certificate. When a scan meets
// it again, it is in use again.
func TestCertificateReplacedAtAnAddressComesBack(t *testing.T) {
	lab := newScanLab(t)
	lab.certificate("a-old", "")
	lab.certificate("b-new", "")
	const address = "203.0.113.5:443"
	lab.scan(scanLabSource, "succeeded", map[string]string{address: "a-old"})
	lab.scan(scanLabSource, "succeeded", map[string]string{address: "b-new"})
	lab.wantStatus("a-old", "superseded", "replaced")
	lab.scan(scanLabSource, "succeeded", map[string]string{address: "a-old"})
	if back := lab.get("a-old"); back.Status != "active" || back.ReplacedAtAddress != "" || back.ReplacedAt != nil || back.ReplacedByFingerprint != "" {
		t.Errorf("met again: %+v; want it active, without a word about a replacement", back)
	}
	lab.wantStatus("b-new", "superseded", "the address shows the old one now")
	lab.scan(scanLabSource, "succeeded", map[string]string{address: "b-new"})
	lab.wantStatus("a-old", "superseded", "replaced again")
	lab.wantStatus("b-new", "active", "in service again")
}

// A scan that still finds an expired certificate in service does not lose its name and place to the
// retention of long-expired certificates, however long ago it was found first.
func TestRetentionKeepsAnExpiredCertificateThatAScanStillFinds(t *testing.T) {
	lab := newScanLab(t)
	ctx := t.Context()
	for _, name := range []string{"d-served", "e-gone"} {
		lab.certificate(name, "")
	}
	lab.exec(`UPDATE certificates SET not_before = now() - interval '900 days', not_after = now() - interval '800 days' WHERE tenant_id = $1`, tenantA)
	recent := lab.clock
	lab.clock = time.Now().UTC().Add(-780 * 24 * time.Hour)
	lab.scan(scanLabSource, "succeeded", map[string]string{"203.0.113.5:443": "d-served", "203.0.113.6:443": "e-gone"})
	lab.clock = recent
	lab.scan(scanLabSource, "partial", map[string]string{"203.0.113.5:443": "d-served"})
	run, err := lab.st.SelectPrivacyRetention(ctx, tenantA, "0d0d0d0d-0000-4000-8000-0000000000c1", privacy.DefaultRetentionPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if run.Counts["certificates"] != 1 {
		t.Fatalf("retention counts %d certificates, want only the one that no scan finds", run.Counts["certificates"])
	}
	if err := lab.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return lab.st.ApplyPrivacyRetentionEnforcedTx(ctx, tx, run) }); err != nil {
		t.Fatal(err)
	}
	for name, retained := range map[string]bool{"d-served": false, "e-gone": true} {
		if c := lab.get(name); strings.HasPrefix(c.Subject, "retained:") != retained || (c.DeploymentLocation == "") != retained {
			t.Errorf("certificate %s: subject %q location %q; retained should be %v", name, c.Subject, c.DeploymentLocation, retained)
		}
	}
}
