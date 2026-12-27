// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The temporary certificate that a new web server needs before its first real one is history once
// trstctl has installed a certificate of its own in the same file and no scan shows it any more.
// A certificate that is gone and was replaced by nothing is not found, also when trstctl keeps the
// file of the same name on another host.
func TestCertificateReplacedAtItsPlaceIsSupersededNotLost(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	const (
		sourceID = "0b0b0b0b-0000-4000-8000-000000000001"
		agentID  = "0b0b0b0b-0000-4000-8000-0000000000a1"
		first    = "0b0b0b0b-0000-4000-8000-0000000000b1"
		second   = "0b0b0b0b-0000-4000-8000-0000000000b2"
		targetID = "0b0b0b0b-0000-4000-8000-0000000000c1"
		identity = "0b0b0b0b-0000-4000-8000-0000000000d1"
		// Another host, where trstctl keeps the file twin.crt.
		otherAgent, otherTarget, otherIdentity = "0b0b0b0b-0000-4000-8000-0000000000a2", "0b0b0b0b-0000-4000-8000-0000000000c2", "0b0b0b0b-0000-4000-8000-0000000000d2"
	)
	temporary, lost, issued, twin := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	run := func(id, ago string) string {
		return "INSERT INTO discovery_runs (id, tenant_id, source_id, status, executed_by_agent_id, created_at, completed_at, target_results) VALUES ('" +
			id + "', '" + tenantA + "', '" + sourceID + "', 'succeeded', '" + agentID + "', now() - interval '" + ago + "', now() - interval '" + ago +
			"', '[{\"kind\":\"filesystem\",\"target\":\"scope\",\"status\":\"succeeded\"}]')"
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, q := range []string{
			`INSERT INTO agents (id, tenant_id, name, status) VALUES ('` + agentID + `', '` + tenantA + `', 'web-1', 'active')`,
			`INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at) VALUES ('` + sourceID + `', '` + tenantA + `', 'agent', 'agent:web-1:filesystem', now(), now())`,
			run(first, "2 hours"), run(second, "1 hour"),
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		for _, row := range []struct{ fingerprint, source, key string }{{temporary, "discovery:agent:filesystem", ""}, {lost, "discovery:agent:filesystem", ""}, {twin, "discovery:agent:filesystem", ""}, {issued, "issued", "issue-1"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, status, issuance_idempotency_key, not_before, not_after)
				VALUES ($1, gen_random_uuid(), 'CN=site', ARRAY['site.example.test'], $2, $3, 'active', $4, now() - interval '1 hour', now() + interval '10 days')`,
				tenantA, row.fingerprint, row.source, row.key); err != nil {
				return err
			}
		}
		for path, fingerprint := range map[string]string{"/etc/nginx/tls/site.crt": temporary, "/etc/nginx/tls/other.crt": lost, "/etc/nginx/tls/twin.crt": twin} {
			if _, err := tx.Exec(ctx, `INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, metadata, discovered_at)
				VALUES (gen_random_uuid(), $1, $2, $3, 'x509_certificate', $4, 'filesystem', $5, '{}', now())`, tenantA, first, sourceID, path, fingerprint); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO deployment_targets (id, tenant_id, name, type, config, revision_id, enabled, created_at, updated_at)
			VALUES ($1, $5, 'nginx-site', 'nginx', jsonb_build_object('cert_path', '/etc/nginx/tls/site.crt', 'required_agent_id', $2::text), 'rev', true, now(), now()),
			       ($3, $5, 'nginx-twin', 'nginx', jsonb_build_object('cert_path', '/etc/nginx/tls/twin.crt', 'required_agent_id', $4::text), 'rev', true, now(), now())`,
			targetID, agentID, otherTarget, otherAgent, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := st.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "web-ops"})
	if err != nil {
		t.Fatal(err)
	}
	for id, target := range map[string]string{identity: targetID, otherIdentity: otherTarget} {
		if err := st.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: "site.example.test",
			Status: "deployed", Attributes: json.RawMessage(`{"deployment_target_id":"` + target + `"}`)}); err != nil {
			t.Fatal(err)
		}
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, idempotency_key, created_at, updated_at)
				VALUES (gen_random_uuid(), $1, $2::uuid, 'connector.deploy', 'nginx', 'nginx-site', $3, 'verified', 'deliver-' || $2::text, now(), now())`, tenantA, id, issued)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	// No warning is due for the temporary certificate that a delivery replaced, also before the
	// next scan says so. Those that nothing replaced are warned about.
	warned := func() []string {
		t.Helper()
		due, err := st.ListAlertableCertificates(ctx, tenantA, time.Now(), time.Now().Add(30*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range due {
			out = append(out, c.Fingerprint)
		}
		slices.Sort(out)
		return out
	}
	if got := warned(); slices.Contains(got, temporary) || !slices.Contains(got, lost) {
		t.Fatalf("warned about %v before the next scan", got)
	}

	var presence store.CertificatePresence
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) (err error) {
		if presence, err = st.CertificatePresenceAfterRunTx(ctx, tx, tenantA, second); err != nil {
			return err
		}
		return st.ApplyCertificatePresenceTx(ctx, tx, tenantA, presence.NotFound, presence.Replaced, presence.InUse, presence.ReplacedByScan, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(presence.Replaced, []string{temporary}) || !slices.Equal(presence.NotFound, []string{lost, twin}) {
		t.Fatalf("replaced %v, not found %v; want the temporary certificate replaced and the others not found", presence.Replaced, presence.NotFound)
	}
	for fingerprint, want := range map[string]string{temporary: "superseded", lost: store.CertificateNotFound, twin: store.CertificateNotFound, issued: "active"} {
		got, err := st.GetCertificateByFingerprint(ctx, tenantA, fingerprint)
		if err != nil || got.Status != want {
			t.Errorf("certificate %s…: status %q (%v), want %q", fingerprint[:1], got.Status, err, want)
		}
	}
	if got := warned(); slices.Contains(got, temporary) || slices.Contains(got, lost) || slices.Contains(got, twin) {
		t.Fatalf("warned about %v after the scan found them gone", got)
	}
}
