// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// A person signs in with a local name, sam. A renewal waits on the queue for the host
// sam-dev.example.test, which has nothing to do with who may sign in. The person is erased.
func TestErasureOfAShortNameLeavesTheHostsOfAWaitingRenewal(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Short names"}); err != nil {
		t.Fatal(err)
	}
	const job = `{"connector":"nginx","target":"sam-dev","target_id":"1d000000-0000-4000-8000-000000000001","identity_id":"1d000000-0000-4000-8000-000000000002","requested_by":"sam",` +
		`"target_config":{"cert_path":"/etc/nginx/sam-dev/site.crt","executor":"agent"},"verify_server_name":"sam-dev.example.test",` +
		`"subject_common_name":"sam-dev.example.test","subject_dns_names":["sam-dev.example.test","www.example.test"]}`
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, 'endpoint.renew', $2, 'waiting-renewal', 'pending')`, tenantA, []byte(job))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, "sam")
	if err != nil {
		t.Fatal(err)
	}
	named := store.WithErasedSubject(ctx, "sam")
	if err := s.WithTenant(named, tenantA, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(named, tx, erasure) }); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'waiting-renewal'`, tenantA).Scan(&after)
	}); err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(job, `"requested_by":"sam"`, `"requested_by":"`+privacy.Placeholder(erasure.SubjectRef)+`"`, 1); after != want {
		t.Errorf("the waiting job after the erasure: %s\nwant %s", after, want)
	}
}

// The same holds for all other waiting work that machines read.
func TestErasureOfAShortNameLeavesTheHostsOfAllWaitingWork(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Short names"}); err != nil {
		t.Fatal(err)
	}
	const job = `{"target":"sam-dev","address":"sam-dev.example.test:443","names":["sam-dev.example.test"]}`
	work := []string{"external-ca.issue", "connector.deploy", "discovery.run", "revocation.probe", "pqc.posture", "ssh.trust.apply", "adcs.revoke",
		"licensed_crypto.migration.reissue", "rollout.step"}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, destination := range work {
			if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, $2, $3, $2, 'pending')`,
				tenantA, destination, []byte(job)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, "sam")
	if err != nil {
		t.Fatal(err)
	}
	named := store.WithErasedSubject(ctx, "sam")
	if err := s.WithTenant(named, tenantA, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(named, tx, erasure) }); err != nil {
		t.Fatal(err)
	}
	for _, destination := range work {
		var after string
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, destination).Scan(&after)
		}); err != nil {
			t.Fatal(err)
		}
		if after != job {
			t.Errorf("%s: the erasure of the person sam changed a host's name: %s", destination, after)
		}
	}
}
