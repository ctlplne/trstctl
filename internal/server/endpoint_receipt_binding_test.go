// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A controller from before the agent-only claim filter could crash after
// claiming a verification. Recover that lease, but never let a controller
// take it back from the relay, even with an exact destination scope.
func TestServedControllerLeavesVerificationForTheNetworkAgent(t *testing.T) {
	ctx := t.Context()
	const kind = relay.KindEndpointVerify
	roles := newRoleHarness(t, []string{mtls.AgentRoleNetwork}, kind)
	h := &agentChannelHarness{servedHarness: roles.servedHarness, client: roles.client, agent: roles.identity}
	box := h.srv.outbox
	scope := orchestrator.DestinationScope{IncludeDestinations: []string{kind}}
	checkQueue := func(t *testing.T, pending, claimed int) {
		t.Helper()
		view, err := h.srv.agentJobPosture(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range view.Queues {
			if q.Kind == kind && q.Enabled && q.Pending == pending && q.Claimed == claimed {
				return
			}
		}
		t.Fatalf("verification queue does not show %d pending and %d claimed", pending, claimed)
	}
	for _, state := range []string{"pending", "expired"} {
		t.Run(state, func(t *testing.T) {
			want := relay.EndpointExpectation{EndpointID: "idle-" + state, Address: "127.0.0.1:5432", Fingerprint: strings.Repeat("a", 64)}
			payload, err := json.Marshal(relay.EndpointVerifyIntent{Endpoints: []relay.EndpointExpectation{want}})
			if err != nil {
				t.Fatal(err)
			}
			var id int64
			if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				var err error
				id, err = box.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: kind, IdempotencyKey: want.EndpointID, Payload: payload})
				if err != nil || state == "pending" {
					return err
				}
				_, err = tx.Exec(ctx, `UPDATE outbox SET status='processing', worker_id='prior-controller', lease_until=now()-interval '1 minute', attempts=1 WHERE tenant_id=$1 AND id=$2`, h.tenant, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if taken, err := box.DispatchOneScoped(ctx, h.srv.obHandler, scope); err != nil || taken {
				t.Fatalf("controller claimed a relay-only check: taken=%t err=%v", taken, err)
			}
			if n, err := box.DispatchScoped(ctx, h.srv.obHandler, scope); err != nil || n != 0 {
				t.Fatalf("repeat sweep: dispatched=%d err=%v", n, err)
			}
			row, err := box.Get(ctx, h.tenant, id)
			if err != nil || row.Status != "pending" || row.LastError != "" || row.Attempts != map[string]int{"pending": 0, "expired": 1}[state] {
				t.Fatalf("pending check changed: status=%s attempts=%d error=%q err=%v", row.Status, row.Attempts, row.LastError, err)
			}
			checkQueue(t, 1, 0)
			got, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{kind}, Limit: 1})
			if err != nil || len(got.Jobs) != 1 {
				t.Fatalf("claim network job: %v", err)
			}
			job := got.Jobs[0]
			if agentJobRow(h.tenant, job.JobID) != id || !bytes.Equal(job.Payload, payload) || job.Attempt != 1 {
				t.Fatal("different work reached the agent")
			}
			checkQueue(t, 0, 1)
			tr := transport.ProbeTranscript{Address: want.Address, Vantage: transport.VantageRelay, ExpectedFingerprint: want.Fingerprint, Reached: false, Error: "controlled connection refusal", ObservedAtUnix: time.Now().Unix()}
			detail, err := json.Marshal(relay.EndpointVerifyReport{Results: []relay.EndpointVerifyResult{{EndpointID: want.EndpointID, Transcript: tr, Detail: tr.Error}}})
			if err != nil {
				t.Fatal(err)
			}
			digest := transport.SweepDigest(append(tr.Canonical(), '\n'))
			accepted, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(detail), digest))
			if err != nil || accepted == nil || !accepted.Accepted {
				t.Fatalf("signed refusal for the recovered job: %v", err)
			}
			checkQueue(t, 0, 0)
			observed, err := h.store.GetEndpointVerification(ctx, h.tenant, want.EndpointID, string(transport.VantageRelay))
			if err != nil || observed.Reached || observed.EvidenceDigest != tr.Digest() {
				t.Fatalf("failed probe was lost: %+v %v", observed, err)
			}
		})
	}
}

// A legitimate signature proves who made the report; the queued intent must
// still decide which endpoint and expected identity that report may describe.
func TestServedEndpointVerificationReceiptBindsTheClaimedIntent(t *testing.T) {
	roles := newRoleHarness(t, []string{mtls.AgentRoleNetwork}, relay.KindEndpointVerify)
	h := &agentChannelHarness{servedHarness: roles.servedHarness, client: roles.client, agent: roles.identity}
	for _, tc := range []struct {
		name      string
		malformed bool
		mutate    func(*relay.EndpointVerifyResult)
	}{
		{name: "malformed", malformed: true},
		{name: "other-endpoint", mutate: func(r *relay.EndpointVerifyResult) { r.EndpointID += "-unclaimed" }},
		{name: "other-address", mutate: func(r *relay.EndpointVerifyResult) { r.Transcript.Address = "127.0.0.1:5433" }},
		{name: "other-expected-leaf", mutate: func(r *relay.EndpointVerifyResult) { r.Transcript.ExpectedFingerprint = strings.Repeat("b", 64) }},
		{name: "host-vantage", mutate: func(r *relay.EndpointVerifyResult) { r.Transcript.Vantage = transport.VantageLocal }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			want := relay.EndpointExpectation{EndpointID: "bound-" + tc.name, Address: "127.0.0.1:5432", ServerName: "db.example.test", Connector: "postgresql", Fingerprint: strings.Repeat("a", 64)}
			payload, err := json.Marshal(relay.EndpointVerifyIntent{Endpoints: []relay.EndpointExpectation{want}})
			if err != nil {
				t.Fatal(err)
			}
			if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key) VALUES ($1,$2,$3,$4)`, h.tenant, relay.KindEndpointVerify, payload, "bound-report:"+tc.name)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointVerify}, Limit: 1})
			if err != nil || len(claimed.Jobs) != 1 {
				t.Fatalf("claim exact verification work: response=%v error=%v", claimed, err)
			}
			job := claimed.Jobs[0]
			if !bytes.Equal(job.Payload, payload) {
				t.Fatal("claimed payload differs from the exact seeded endpoint intent")
			}
			valid := relay.EndpointVerifyResult{EndpointID: want.EndpointID, Transcript: transport.ProbeTranscript{Address: want.Address, ServerName: want.ServerName, Vantage: transport.VantageRelay, ExpectedFingerprint: want.Fingerprint, Reached: false, Error: "controlled connection refusal", ObservedAtUnix: time.Now().UTC().Unix()}, Detail: "controlled connection refusal"}
			bad := valid
			if tc.mutate != nil {
				tc.mutate(&bad)
			}
			badDetail, err := json.Marshal(relay.EndpointVerifyReport{Results: []relay.EndpointVerifyResult{bad}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.malformed {
				badDetail = []byte("{")
			}
			digest := transport.SweepDigest(append(bad.Transcript.Canonical(), '\n'))
			accepted, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(badDetail), digest))
			if err == nil && accepted != nil && accepted.Accepted {
				t.Fatal("correctly signed but unbound verification report completed the claim")
			}
			assertJobNotCompleted(t, ctx, h, job.JobID)
			observations, err := h.store.ListEndpointVerifications(ctx, h.tenant)
			if err != nil {
				t.Fatal(err)
			}
			for _, observed := range observations {
				if observed.EndpointID == want.EndpointID || observed.EndpointID == bad.EndpointID {
					t.Fatal("rejected report still changed endpoint health")
				}
			}

			// A corrected observation retries the same still-owned claim. Its
			// failed handshake must persist without invented certificate dates.
			goodDetail, err := json.Marshal(relay.EndpointVerifyReport{Results: []relay.EndpointVerifyResult{valid}})
			if err != nil {
				t.Fatal(err)
			}
			digest = transport.SweepDigest(append(valid.Transcript.Canonical(), '\n'))
			accepted, err = h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(goodDetail), digest))
			if err != nil || accepted == nil || !accepted.Accepted {
				t.Fatalf("corrected same-claim observation: response=%v error=%v", accepted, err)
			}
			observed, err := h.store.GetEndpointVerification(ctx, h.tenant, want.EndpointID, string(transport.VantageRelay))
			if err != nil || observed.Reached || observed.Address != want.Address || observed.ExpectedFingerprint != want.Fingerprint || !observed.NotAfter.IsZero() || observed.LastCheckedAt.IsZero() {
				t.Fatalf("corrected failed observation was lost or rebound: %+v error=%v", observed, err)
			}
		})
	}
}
