// SPDX-License-Identifier: BUSL-1.1

package reprotect

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/events"
	corestore "trstctl.com/trstctl/internal/store"
)

// CheckDurableWorkerRedelivery exercises the worker's private writers against
// successive lifetimes of the installed source assembled by the external test.
func CheckDurableWorkerRedelivery(t *testing.T, st *corestore.Store, ev depstate.ReprotectionCompletedV1, open func() (*events.Log, func())) {
	t.Helper()
	ctx := t.Context()
	log, closeSource := open()
	first := eventSink{log: log, store: st}
	var group sync.WaitGroup
	errorsSeen := make(chan error, 2)
	recorded := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			newEvent, err := first.AppendReprotectionCompleted(ctx, ev)
			recorded <- newEvent
			errorsSeen <- err
		}()
	}
	group.Wait()
	close(errorsSeen)
	close(recorded)
	for err := range errorsSeen {
		if err != nil {
			t.Fatalf("concurrent exact completion: %v", err)
		}
	}
	created := 0
	for wasCreated := range recorded {
		if wasCreated {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("concurrent completion appends = %d, want 1", created)
	}
	revocation := depstate.RevocationCompletedV1{
		TenantID: ev.TenantID, KeyID: ev.KeyID, JobID: ev.JobID, Dependent: ev.Dependent,
		Destination: "qa-local-relying-party",
	}
	if recorded, err := first.AppendRevocationCompleted(ctx, revocation); err != nil || !recorded {
		t.Fatalf("first revocation completion recorded = %t: %v", recorded, err)
	}
	if recorded, err := first.AppendRevocationCompleted(ctx, revocation); err != nil || recorded {
		t.Fatalf("repeated revocation completion recorded = %t: %v", recorded, err)
	}
	link := CredentialSupersession{
		TenantID: ev.TenantID, JobID: ev.JobID, IdempotencyKey: "qa-job-a",
		OldCredentialID: "leaf-a", NewCredentialID: "leaf-b", SuccessorKeyID: "ca-b",
	}
	firstSupersession := eventCredentialSupersessionRecorder{log: log, store: st}
	if err := firstSupersession.RecordCredentialSupersession(ctx, link); err != nil {
		t.Fatal(err)
	}
	if err := firstSupersession.RecordCredentialSupersession(ctx, link); err != nil {
		t.Fatal(err)
	}
	closeSource()
	log, closeSource = open()
	second := eventSink{log: log, store: st}
	if newEvent, err := second.AppendReprotectionCompleted(ctx, ev); err != nil || newEvent {
		t.Fatalf("cold replay of exact completion: %v", err)
	}
	if recorded, err := second.AppendRevocationCompleted(ctx, revocation); err != nil || recorded {
		t.Fatalf("cold replay of exact revocation completion recorded = %t: %v", recorded, err)
	}
	secondSupersession := eventCredentialSupersessionRecorder{log: log, store: st}
	if err := secondSupersession.RecordCredentialSupersession(ctx, link); err != nil {
		t.Fatalf("cold replay of exact supersession: %v", err)
	}
	changedLink := link
	changedLink.NewCredentialID = "leaf-other"
	if err := secondSupersession.RecordCredentialSupersession(ctx, changedLink); !errors.Is(err, ErrCompletionConflict) {
		t.Fatalf("changed replacement after restart = %v, want ErrCompletionConflict", err)
	}
	conflict := ev
	conflict.SuccessorKeyID = "ca-other"
	if _, err := second.AppendReprotectionCompleted(ctx, conflict); !errors.Is(err, ErrCompletionConflict) {
		t.Fatalf("changed successor after restart = %v, want ErrCompletionConflict", err)
	}
	count := 0
	revocationCount := 0
	supersessionCount := 0
	if err := log.Replay(ctx, 0, func(item events.Event) error {
		if item.TenantID == ev.TenantID && item.Type == depstate.TypeReprotectionCompleted &&
			strings.Contains(string(item.Data), `"job_id":"job-a"`) {
			count++
		}
		if item.TenantID == revocation.TenantID && item.Type == depstate.TypeRevocationCompleted &&
			strings.Contains(string(item.Data), `"destination":"qa-local-relying-party"`) {
			revocationCount++
		}
		if item.TenantID == link.TenantID && item.Type == TypeCredentialSupersession &&
			strings.Contains(string(item.Data), `"JobID":"job-a"`) {
			supersessionCount++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("durable completion events = %d, want 1", count)
	}
	if revocationCount != 1 {
		t.Fatalf("durable revocation completion events = %d, want 1", revocationCount)
	}
	if supersessionCount != 1 {
		t.Fatalf("durable supersession events = %d, want 1", supersessionCount)
	}
	plan := CredentialPlan{
		Job: Job{ID: ev.JobID, TenantID: ev.TenantID, KeyID: ev.KeyID,
			Kind: JobKindReIssue, Dependent: ev.Dependent, IdempotencyKey: "qa-job-a"},
		IdentityID: "identity-a", SuccessorAuthorityID: "ca-b", PredecessorFingerprint: "old-fingerprint",
		PredecessorSPKISHA256: "old-spki", TargetID: "target-a",
		TargetRevisionID: "revision-a", RequiredAgentID: "host-a",
		Connector: "apache", VerifyAddress: "127.0.0.1:10443",
		VerifyServerName: "reprotect.qa.invalid", TTLSeconds: 3600,
	}
	ledger := NewCredentialPlanLedger(log, st)
	if recorded, err := ledger.Record(ctx, plan); err != nil || !recorded {
		t.Fatalf("first credential plan recorded=%t: %v", recorded, err)
	}
	closeSource()
	log, _ = open()
	ledger = NewCredentialPlanLedger(log, st)
	if recorded, err := ledger.Record(ctx, plan); err != nil || recorded {
		t.Fatalf("cold exact plan replay recorded=%t: %v", recorded, err)
	}
	loaded, found, err := ledger.Load(ctx, plan.Job.TenantID, plan.Job.ID)
	if err != nil || !found || loaded.SuccessorAuthorityID != plan.SuccessorAuthorityID || loaded.TargetRevisionID != plan.TargetRevisionID {
		t.Fatalf("cold plan readback = %#v found=%t: %v", loaded, found, err)
	}
	changed := plan
	changed.SuccessorAuthorityID = "ca-other"
	if _, err := ledger.Record(ctx, changed); !errors.Is(err, ErrCompletionConflict) {
		t.Fatalf("changed successor after restart = %v, want conflict", err)
	}
	changed = plan
	changed.TargetRevisionID = "revision-other"
	if _, err := ledger.Record(ctx, changed); !errors.Is(err, ErrCompletionConflict) {
		t.Fatalf("changed target revision after restart = %v, want conflict", err)
	}
}
