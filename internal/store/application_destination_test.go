// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The provider can finish while every network relay is offline. Exercise the
// durable receipt projection, then let a different transaction claim the work.
func TestApplicationDeliveryReadback(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	seedAgentJobTenant(t, ctx, s, tenantA)
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantB, Name: "other"}); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	owner, agent := guuid.NewString(), guuid.NewString()
	must(s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: "service", Name: "orders"}))
	at := time.Now().UTC().Truncate(time.Second).Add(900 * time.Millisecond)
	var sequence uint64
	var jobID int64
	makeDelivery := func(count int) (store.ConnectorDeliveryReceipt, store.ApplicationBackendReview) {
		t.Helper()
		id := guuid.NewString()
		review := store.ApplicationBackendReview{ReviewID: guuid.NewString(), ReviewedAt: at.Add(-time.Minute)}
		for i := 0; i < count; i++ {
			target := store.DeploymentTarget{TenantID: tenantA, ID: guuid.NewString(), Name: fmt.Sprintf("%s-%d", id, i), Type: "file",
				Config: json.RawMessage(fmt.Sprintf(`{"verify_address":"%s-%d.example.test:443","verify_server_name":"orders.example.test"}`, id, i))}
			must(s.UpsertDeploymentTarget(ctx, target))
			saved, err := s.GetDeploymentTarget(ctx, tenantA, target.ID)
			must(err)
			review.Backends = append(review.Backends, store.BackendRevision{TargetID: saved.ID, Revision: saved.RevisionID})
		}
		primary := review.Backends[0].TargetID
		must(s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, Kind: store.KindX509Certificate, OwnerID: owner, Name: id, Status: "deployed",
			Attributes: json.RawMessage(fmt.Sprintf(`{"deployment_target_id":%q}`, primary))}))
		fingerprint := strings.ReplaceAll(id, "-", "") + strings.Repeat("b", 32)
		_, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Fingerprint: fingerprint, Subject: id, Serial: id})
		must(err)
		sequence++
		must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.CheckBackendReviewTx(ctx, tx, tenantA, id, "", review.Backends); err != nil {
				return err
			}
			return s.ApplyApplicationBackendReviewTx(ctx, tx, tenantA, id, review, sequence)
		}))
		jobID++
		outbox := jobID
		sequence++
		return store.ConnectorDeliveryReceipt{ID: guuid.NewString(), TenantID: tenantA, IdentityID: &id, BoundTargetID: primary, Target: "orders", Connector: "file",
			Destination: jobDeploy, Status: "delivered", IdempotencyKey: "deployment-" + id, OutboxID: &outbox, EventSequence: sequence, CommandQueuedAt: at.Add(-time.Second), CreatedAt: at, UpdatedAt: at, Fingerprint: fingerprint}, review
	}
	project := func(c context.Context, r store.ConnectorDeliveryReceipt) {
		t.Helper()
		must(s.WithTenant(c, tenantA, func(tx pgx.Tx) error { return s.ApplyConnectorDeliveryRecordedTx(c, tx, r) }))
	}
	claim := func(tenant, role string, now time.Time, n int) []store.AgentJob {
		t.Helper()
		jobs, err := s.ClaimAgentJobs(ctx, tenant, agent, []string{jobVerify}, []string{role}, 10, time.Minute, now)
		must(err)
		if len(jobs) != n {
			t.Fatalf("got %d verification jobs, expected %d", len(jobs), n)
		}
		return jobs
	}
	countRows := func(status string, n int) {
		t.Helper()
		var total int
		must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination='endpoint.verify' AND status=$2`, tenantA, status).Scan(&total)
		}))
		if total != n {
			t.Fatalf("got %d %s verification requests, want %d", total, status, n)
		}
	}
	due := at.Add(3 * time.Second)
	r, _ := makeDelivery(2)
	abort := errors.New("rollback fixture")
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyConnectorDeliveryRecordedTx(ctx, tx, r); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	countRows("pending", 0)
	project(store.WithEffectsAlreadyQueued(ctx), r)
	countRows("pending", 0)
	failed, _ := makeDelivery(2)
	failed.Status = "failed"
	project(ctx, failed)
	countRows("pending", 0)
	r, review := makeDelivery(2)
	project(ctx, r)
	project(ctx, r)
	r.ID = guuid.NewString() // A retry can allocate a different receipt for the same command.
	sequence++
	r.EventSequence = sequence
	project(ctx, r)
	countRows("pending", 1)
	// A real relay writes its local verification as a second receipt.
	// Only the delivery owns the command reference. A matching second
	// receipt must preserve the request and cannot schedule a second one.
	confirmation := func(r store.ConnectorDeliveryReceipt) store.ConnectorDeliveryReceipt {
		sequence++
		v := r
		v.ID, v.EventSequence, v.Status, v.OutboxID = guuid.NewString(), sequence, "verified", nil
		v.IdempotencyKey += ":verified"
		v.UpdatedAt = at.Add(50 * time.Millisecond)
		return v
	}
	project(ctx, confirmation(r))
	countRows("pending", 1)
	claim(tenantA, "network", at, 0)
	claim(tenantA, "host", due, 0)
	claim(tenantB, "network", due, 0)
	jobs := claim(tenantA, "network", due, 1)
	var got struct {
		Endpoints []store.ReviewedDestination `json:"endpoints"`
	}
	decoder := json.NewDecoder(bytes.NewReader(jobs[0].Payload))
	decoder.DisallowUnknownFields()
	must(decoder.Decode(&got))
	if len(got.Endpoints) != 2 {
		t.Fatalf("delivery selected %d targets", len(got.Endpoints))
	}
	for _, d := range got.Endpoints {
		if d.Fingerprint != r.Fingerprint || d.ServerName != "orders.example.test" || d.Connector != "file" {
			t.Fatal("reviewed delivery was not preserved")
		}
	}
	// A lease expires after a crash. A replacement review with the very
	// same addresses still invalidates the outstanding request.
	review.ReviewID = guuid.NewString()
	sequence++
	must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyApplicationBackendReviewTx(ctx, tx, tenantA, *r.IdentityID, review, sequence)
	}))
	claim(tenantA, "network", due.Add(2*time.Minute), 0)
	countRows("cancelled", 1)
	project(ctx, r)
	countRows("pending", 0)
	for i, change := range []string{"changed", "deleted", "disabled", "route", "retired", "different verification", "redelivery"} {
		r, review = makeDelivery(2)
		project(ctx, r)
		countRows("pending", 1)
		member := review.Backends[1].TargetID
		switch change {
		case "different verification":
			v := confirmation(r)
			v.IdempotencyKey = "unrelated:verified"
			project(ctx, v)
		case "redelivery":
			jobID++
			second := jobID
			sequence++
			r.EventSequence, r.ID, r.OutboxID = sequence, guuid.NewString(), &second
			r.IdempotencyKey = "new-delivery"
			r.UpdatedAt = at.Add(time.Minute)
			project(ctx, r)
			countRows("pending", 2)
		case "deleted":
			must(s.DeleteDeploymentTarget(ctx, tenantA, member))
		case "changed", "disabled":
			d, err := s.GetDeploymentTarget(ctx, tenantA, member)
			must(err)
			if change == "changed" {
				d.Config = json.RawMessage(`{"verify_address":"elsewhere.example.test:443"}`)
			} else {
				d.EnabledSet = true
				d.Enabled = false
			}
			must(s.UpsertDeploymentTarget(ctx, d))
		case "route", "retired":
			identity, err := s.GetIdentity(ctx, tenantA, *r.IdentityID)
			must(err)
			if change == "route" {
				identity.Attributes = json.RawMessage(fmt.Sprintf(`{"deployment_target_id":%q}`, member))
			} else {
				identity.Status = "retired"
			}
			must(s.UpsertIdentity(ctx, identity))
		}
		claim(tenantA, "network", due, 0)
		countRows("cancelled", i+2)
		if change == "redelivery" {
			// The newer command remains and can be claimed when due.
			countRows("pending", 1)
			claim(tenantA, "network", due.Add(time.Minute), 1)
			must(s.DeleteDeploymentTarget(ctx, tenantA, member))
			claim(tenantA, "network", due.Add(3*time.Minute), 0)
			countRows("cancelled", i+3)
		}
		countRows("pending", 0)
	}
	// Both bounded batches must survive replay and include every member once.
	r, review = makeDelivery(store.MaxApplicationBackends)
	project(ctx, r)
	project(ctx, r)
	countRows("pending", 2)
	seen := map[string]bool{}
	for range 2 {
		job := claim(tenantA, "network", due, 1)[0]
		must(json.Unmarshal(job.Payload, &got))
		if len(got.Endpoints) != 50 {
			t.Fatalf("batch size = %d", len(got.Endpoints))
		}
		for _, d := range got.Endpoints {
			if seen[d.EndpointID] || d.Fingerprint != r.Fingerprint {
				t.Fatal("wrong or repeated listener")
			}
			seen[d.EndpointID] = true
		}
		must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET status='delivered', delivered_at=$3, claim_completed_at=$3 WHERE tenant_id=$1 AND id=$2`, tenantA, job.ID, due)
			return err
		}))
	}
	if len(seen) != store.MaxApplicationBackends {
		t.Fatal("incomplete readback")
	}
	claim(tenantA, "network", due, 0)

	// A deliberate check covers all 100 members even after the delivery jobs
	// completed. Replaying the same request must never fan out a second time.
	var recheck store.ApplicationRecheck
	must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var err error
		recheck, err = s.PrepareApplicationRecheckTx(ctx, tx, tenantA, *r.IdentityID, review.ReviewID, r.Fingerprint)
		return err
	}))
	if recheck.ReceiptID != r.ID || recheck.Expected != store.MaxApplicationBackends {
		t.Fatal("missing complete delivery scope")
	}
	apply := func(c context.Context, requestID string, abortTx bool) error {
		return s.WithTenant(c, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyApplicationRecheckTx(c, tx, tenantA, requestID, at, recheck); err != nil {
				return err
			}
			if abortTx {
				return abort
			}
			return nil
		})
	}
	requestID := guuid.NewString()
	if err := apply(ctx, requestID, true); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	countRows("pending", 0)
	must(apply(store.WithEffectsAlreadyQueued(ctx), requestID, false))
	countRows("pending", 0)
	must(apply(ctx, requestID, false))
	must(apply(ctx, requestID, false))
	countRows("pending", 2)
	claim(tenantB, "network", due, 0)
	claim(tenantA, "host", due, 0)
	first := claim(tenantA, "network", due, 1)[0]
	if !strings.HasSuffix(first.IdempotencyKey, ":"+requestID) {
		t.Fatal("manual request identity lost")
	}
	must(json.Unmarshal(first.Payload, &got))
	if len(got.Endpoints) != 50 {
		t.Fatalf("first batch %d", len(got.Endpoints))
	}
	// Change a member of the first page before a lease retry. The second
	// page must also stop even though all of its members might still match.
	memberID := got.Endpoints[0].EndpointID
	if i := strings.LastIndexByte(memberID, '/'); i >= 0 {
		memberID = memberID[i+1:]
	}
	must(apply(ctx, guuid.NewString(), false))
	countRows("pending", 4)
	must(s.DeleteDeploymentTarget(ctx, tenantA, memberID))
	claim(tenantA, "network", due.Add(2*time.Minute), 0)
	countRows("pending", 2)
	claim(tenantA, "network", due.Add(2*time.Minute), 0)
	countRows("pending", 0)
	must(apply(ctx, guuid.NewString(), false))
	countRows("pending", 0)
	err = s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := s.PrepareApplicationRecheckTx(ctx, tx, tenantA, *r.IdentityID, review.ReviewID, r.Fingerprint)
		return err
	})
	if !errors.Is(err, store.ErrBackendReviewConflict) {
		t.Fatalf("expected explicit conflict for missing member: %v", err)
	}
}
