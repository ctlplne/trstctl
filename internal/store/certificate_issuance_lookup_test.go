// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Explain the actual statements the three readers send. PostgreSQL can switch
// a frequently prepared query to a generic plan, which cannot infer that an
// unknown argument satisfies the issuance index's nonempty-key predicate.
func TestCertificateIssuanceLookupsUseIndexWithGenericPlan(t *testing.T) {
	ctx := t.Context()
	s, trace := tracedStore(t)
	const identity = "c3060000-0000-4000-8000-000000000001"
	const key = "issue:transition:100"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "issuance lookup"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint, issuance_idempotency_key, serial)
			SELECT gen_random_uuid(), $1, 'fixture', 'fp-' || n, CASE WHEN n=1 THEN '' ELSE 'issue:transition:' || n END, n::text
			FROM generate_series(1, 4096) n`, tenantA)
		if err != nil {
			return err
		}
		return s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{
			IdentityID: identity, Seq: 1, FromState: "requested", ToState: "issued",
			EventType: "identity.issued", IdempotencyKey: "100", OccurredAt: time.Now(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE certificates"); err != nil {
		t.Fatal(err)
	}
	trace.take()
	trace.takeBatched()
	certs, err := s.ListCertificatesByIssuanceIdempotencyKey(ctx, tenantA, key)
	if err != nil || len(certs) != 1 || certs[0].Serial != "100" {
		t.Fatalf("issuance list returned %d records, err=%v", len(certs), err)
	}
	leaf, err := s.GetIssuedCertificateRecovery(ctx, tenantA, key)
	if err != nil || leaf.Serial != "100" {
		t.Fatalf("recovered serial=%q, err=%v", leaf.Serial, err)
	}
	result, err := s.GetIdentityIssuanceResult(ctx, tenantA, identity, "100")
	if err != nil || result.Certificate == nil || result.Certificate.Serial != "100" {
		t.Fatalf("accepted transition did not return its certificate, err=%v", err)
	}
	statements := append(trace.take(), trace.takeBatched()...)
	lookups := 0
	for _, statement := range statements {
		if !strings.Contains(statement, "FROM certificates") {
			continue
		}
		lookups++
		plan := explainIssuedLookup(t, s, statement, key)
		if !strings.Contains(plan, "certificates_issuance_idempotency_idx") {
			t.Errorf("issuance lookup misses its index under a generic plan:\n%s", plan)
		}
	}
	if lookups != 3 {
		t.Fatalf("explained %d certificate lookups, want 3", lookups)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantA, ""); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("empty key must neither recover inventory nor authorize fresh issuance, err=%v", err)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantB, key); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other tenant recovered certificate, err=%v", err)
	}
	if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Fingerprint: "duplicate", IssuanceIdempotencyKey: key}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantA, key); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("duplicate issuance did not report conflict, err=%v", err)
	}
	if _, err := s.GetIdentityIssuanceResult(ctx, tenantA, identity, "100"); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("ambiguous identity result did not report conflict, err=%v", err)
	}
	certs, err = s.ListCertificatesByIssuanceIdempotencyKey(ctx, tenantA, key)
	if err != nil || len(certs) != 2 {
		t.Fatalf("issuance list returned %d records for shared key, err=%v", len(certs), err)
	}
}

func TestIssuanceDeliveryLookupRejectsAmbiguousReceiverKeys(t *testing.T) {
	ctx := t.Context()
	s, trace := tracedStore(t)
	seedTwoTenants(t, s)
	const id = "c3060000-0000-4000-8000-000000000002"
	const key = "retained-command"
	const receiverKey = "transition:" + key
	payload := []byte(`{"identity_id":"` + id + `","to":"issued"}`)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,payload,idempotency_key,status)
			SELECT $1,'ca.issue','{}','old-'||n,'delivered' FROM generate_series(1,16384) n`, tenantA)
		if err != nil {
			return err
		}
		return s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{
			IdentityID: id, Seq: 1, FromState: "requested", ToState: "issued", EventType: "identity.issued", IdempotencyKey: key, OccurredAt: time.Now(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	insertReceipt := func(tenant, destination, status string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,payload,idempotency_key,status) VALUES ($1,$2,$3,$4,$5)`, tenant, destination, payload, receiverKey, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	insertReceipt(tenantB, "ca.issue", "failed")
	insertReceipt(tenantA, "ca.issue", "delivered")
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE outbox"); err != nil {
		t.Fatal(err)
	}
	trace.take()
	trace.takeBatched()
	result, err := s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if err != nil || result.Delivery == nil || result.Delivery.Status != "delivered" {
		t.Fatalf("sole tenant receipt = %+v, err = %v", result.Delivery, err)
	}
	var deliveryQueries int
	for _, statement := range trace.takeBatched() { // with the transitions, in one trip
		if !strings.Contains(statement, "FROM outbox") {
			continue
		}
		deliveryQueries++
		plan := explainIssuedLookup(t, s, statement, receiverKey, id)
		if strings.Count(plan, "outbox_receiver_key_idx") < 2 {
			t.Errorf("both receiver lookups must use the history index:\n%s", plan)
		}
	}
	if deliveryQueries != 1 {
		t.Fatalf("explained %d receiver lookups, want 1", deliveryQueries)
	}
	insertReceipt(tenantA, "ca.issue", "failed")
	result, err = s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if !errors.Is(err, store.ErrIdempotencyConflict) || result.Delivery != nil {
		t.Errorf("conflicting delivery states returned receipt %+v, err = %v", result.Delivery, err)
	}
}

// The statements come from the actual reader. The tenant and keys in EXECUTE
// are constants supplied by these tests.
func explainIssuedLookup(t *testing.T, s *store.Store, statement, key string, identity ...string) string {
	t.Helper()
	ctx := t.Context()
	var plan string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
			return err
		}
		if _, err := tx.Conn().Prepare(ctx, "issued_lookup", statement); err != nil {
			return err
		}
		explain := "EXPLAIN (ANALYZE, BUFFERS) EXECUTE issued_lookup($1, $2)"
		args := []any{pgx.QueryExecModeSimpleProtocol, tenantA, key}
		if len(identity) == 1 {
			explain = "EXPLAIN (ANALYZE, BUFFERS) EXECUTE issued_lookup($1, $2, $3)"
			args = append(args, identity[0])
		}
		rows, err := tx.Query(ctx, explain, args...)
		if err != nil {
			return err
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		plan = strings.Join(lines, "\n")
		return tx.Conn().Deallocate(ctx, "issued_lookup")
	}); err != nil {
		t.Fatal(err)
	}
	t.Log(plan)
	return plan
}

// The parent can be delivered while its agent is still waiting. The two keys
// must be checked independently even though they share a database round trip.
func TestIssuanceDeliveryFollowsOnlyTheBoundHostJob(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	const id = "c3060000-0000-4000-8000-000000000003"
	const key = "agent-request"
	const childKey = "host-issue:issue:transition:" + key
	payload := []byte(`{"identity_id":"` + id + `","to":"issued"}`)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{
			IdentityID: id, Seq: 1, FromState: "requested", ToState: "issued", EventType: "identity.issued", IdempotencyKey: key, OccurredAt: time.Now(),
		}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,payload,idempotency_key,status)
        VALUES ($1,'ca.issue',$2,$3,'delivered')`, tenantA, payload, "transition:"+key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	enqueue := func(tenant string, body []byte) int64 {
		t.Helper()
		var job int64
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox (tenant_id,destination,payload,idempotency_key,required_agent_role,status)
                VALUES ($1,'endpoint.renew',$2,$3,'host','pending') RETURNING id`, tenant, body, childKey).Scan(&job)
		}); err != nil {
			t.Fatal(err)
		}
		return job
	}
	enqueue(tenantB, payload)
	enqueue(tenantA, []byte(`{"identity_id":"c3060000-0000-4000-8000-000000000004"}`))
	result, err := s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if err != nil || result.Delivery == nil || result.Delivery.Agent || result.Delivery.Status != "delivered" {
		t.Fatalf("unrelated child replaced the parent receipt, err=%v", err)
	}
	job := enqueue(tenantA, payload)
	result, err = s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if err != nil || result.Delivery == nil || !result.Delivery.Agent || result.Delivery.Status != "pending" || result.Certificate != nil {
		t.Fatalf("parent acknowledgement hid pending agent work, err=%v", err)
	}
	agentKey, ok := store.AgentCSRKey(tenantA, job, 0, "0123456789abcdef")
	if !ok {
		t.Fatal("could not encode job")
	}
	cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Fingerprint: "agent", IssuanceIdempotencyKey: agentKey})
	if err != nil {
		t.Fatal(err)
	}
	result, err = s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if err != nil || result.Certificate == nil || result.Certificate.ID != cert.ID || result.Delivery == nil || !result.Delivery.Agent {
		t.Fatalf("bound agent certificate missing, err=%v", err)
	}
	enqueue(tenantA, payload)
	result, err = s.GetIdentityIssuanceResult(ctx, tenantA, id, key)
	if !errors.Is(err, store.ErrIdempotencyConflict) || result.Delivery != nil || result.Certificate != nil {
		t.Fatalf("ambiguous agent handoff returned evidence, err=%v", err)
	}
}
