// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/lifecycle"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A client's renewal supersedes what it replaced when it is recorded, and a rebuild of the read
// model from the events gives the same rows. Rows that an earlier version recorded, with every
// replaced certificate still active, are brought to those rows by migration 0649.
func TestClientRenewalSupersededStateSurvivesRebuildAndMatchesTheMigration(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	_, _, log := newLifecycleManagerWithLog(t, s, lifecycle.Config{RenewBefore: 30 * 24 * time.Hour, AlertBefore: 14 * 24 * time.Hour})
	orch := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	now := time.Now().UTC().Truncate(time.Second)
	n := 0
	recordAs := func(tenant, name, protocol, source, key string, start time.Time) store.Certificate {
		t.Helper()
		n++
		end := start.Add(72 * time.Hour)
		c, err := orch.RecordCertificate(ctx, tenant, store.Certificate{
			Subject: "CN=" + name, SANs: []string{name}, Issuer: "CN=Test CA", Serial: fmt.Sprint(n), Fingerprint: fmt.Sprintf("%064x", n),
			KeyAlgorithm: "ECDSA-P256", NotBefore: &start, NotAfter: &end, Source: source, IssuanceIdempotencyKey: key, EnrollmentProtocol: protocol,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	record := func(tenant, name, source, key string, start time.Time) store.Certificate {
		t.Helper()
		return recordAs(tenant, name, "", source, key, start)
	}
	revoke := func(c store.Certificate) {
		t.Helper()
		if err := orch.RevokeCertificate(ctx, tenantA, c.Fingerprint, c.Serial, "keyCompromise", now); err != nil {
			t.Fatal(err)
		}
	}
	// Four devices that renewed three times, in two sources, one of them recorded out of order,
	// one certificate revoked before it was replaced, a manual certificate and another tenant.
	for d := range 4 {
		source, key := "protocol:est", fmt.Sprintf("protocol-issue:est:%d-", d)
		if d%2 == 1 {
			source, key = "protocol:scep", fmt.Sprintf("protocol-issue:scep:%d-", d)
		}
		order := []int{3, 2, 1, 0}
		if d == 2 {
			order = []int{0, 3, 1, 2}
		}
		for _, k := range order {
			record(tenantA, fmt.Sprintf("device-%d.example.test", d), source, key+fmt.Sprint(k), now.Add(-time.Duration(k)*48*time.Hour-12*time.Hour))
		}
	}
	revoke(record(tenantA, "revoked.example.test", "protocol:est", "protocol-issue:est:r0", now.Add(-110*time.Hour)))
	record(tenantA, "revoked.example.test", "protocol:est", "protocol-issue:est:r1", now.Add(-12*time.Hour))
	record(tenantA, "manual.example.test", "protocol:est", "", now.Add(-100*time.Hour))
	record(tenantA, "manual.example.test", "protocol:est", "", now.Add(-12*time.Hour))
	record(tenantB, "device-0.example.test", "protocol:est", "protocol-issue:est:x", now.Add(-100*time.Hour))
	// A successor that was revoked before the certificate it replaced arrived; a client whose
	// profile moved to another authority; and a crypto migration's certificate, which replaces
	// nothing by its name.
	revoke(record(tenantA, "gone.example.test", "protocol:est", "protocol-issue:est:g1", now.Add(-12*time.Hour)))
	record(tenantA, "gone.example.test", "protocol:est", "protocol-issue:est:g0", now.Add(-60*time.Hour))
	record(tenantA, "moved.example.test", "protocol:acme", "protocol-issue:acme:m0", now.Add(-60*time.Hour))
	recordAs(tenantA, "moved.example.test", "acme", "external-ca:0c0c0c0c-0000-4000-8000-00000000ca01", "protocol-issue:acme:m1", now.Add(-12*time.Hour))
	record(tenantA, "site.example.test", "protocol:acme", "protocol-issue:acme:s0", now.Add(-60*time.Hour))
	record(tenantA, "site.example.test", "protocol:acme", "protocol-issue:licensed-crypto-migration:run:asset", now.Add(-12*time.Hour))
	// Two certificates of one Kubernetes object, the second recorded after the cluster's report.
	older := record(tenantA, "app.example.test", "issued", "", now.Add(-40*time.Hour))
	cluster := "sha256:" + strings.Repeat("c", 64)
	request := func(uid, fingerprint string) projections.KubernetesPostureResource {
		return projections.KubernetesPostureResource{Namespace: "default", Name: uid, UID: uid, ResourceVersion: "1", State: "ready", Reason: "signed",
			PublicHash: fingerprint, ParentUID: "object-app", ParentName: "app"}
	}
	none := projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{}}
	report, err := projections.MarshalKubernetesPostureReport(projections.KubernetesControllerPostureReported{
		ReportID: "0c0c0c0c-0000-4000-8000-00000000c002", AgentID: "0c0c0c0c-0000-4000-8000-00000000c001", ClusterID: cluster, ReconcileIntervalSeconds: 30,
		CertificateSigning: none, TrustBundles: none,
		CertificateRequests: &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{
			request("request-1", older.Fingerprint), request("request-2", fmt.Sprintf("%064x", n+1))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reported, err := log.Append(ctx, events.Event{Type: projections.EventKubernetesControllerPostureReported, TenantID: tenantA, Data: report})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(s).Apply(ctx, reported); err != nil {
		t.Fatal(err)
	}
	record(tenantA, "app.example.test", "issued", "", now.Add(-10*time.Hour))

	const snapshot = `SELECT tenant_id::text, id::text, fingerprint, status, renewed_at FROM certificates ORDER BY tenant_id, fingerprint`
	read := func() string {
		t.Helper()
		rows, err := s.SystemPool().Query(ctx, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out strings.Builder
		for rows.Next() {
			var tenant, id, fingerprint, status string
			var renewed *time.Time
			if err := rows.Scan(&tenant, &id, &fingerprint, &status, &renewed); err != nil {
				t.Fatal(err)
			}
			at := "-"
			if renewed != nil {
				at = renewed.UTC().Format(time.RFC3339Nano)
			}
			fmt.Fprintf(&out, "%s %s %.8s %s %s\n", tenant[:2], id[len(id)-6:], fingerprint[56:], status, at)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	live := read()
	if got := strings.Count(live, " superseded "); got != 12+3 {
		t.Fatalf("recording left %d superseded certificates, want 15 (three of each of four devices and three more)\n%s", got, live)
	}
	if strings.Count(live, " revoked ") != 2 || strings.Count(live, " active ") != 4+1+2+1+4 {
		t.Fatalf("unexpected statuses:\n%s", live)
	}

	// The rows of the earlier version: every replaced certificate still active.
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE certificates SET status = 'active', renewed_at = NULL WHERE tenant_id = $1 AND status = 'superseded'`, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	migration, err := os.ReadFile("../store/migrations/0649_certificates_client_renewal_superseded.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	if migrated := read(); migrated != live {
		t.Errorf("the migration leaves other rows than recording does\nrecorded:\n%s\nmigrated:\n%s", live, migrated)
	}

	if err := projections.New(s).Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if rebuilt := read(); rebuilt != live {
		t.Errorf("a rebuild from the events leaves other rows than recording does\nrecorded:\n%s\nrebuilt:\n%s", live, rebuilt)
	}
}
