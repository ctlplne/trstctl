// SPDX-License-Identifier: BUSL-1.1

package revoke_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/orchestrator"
)

// flakyEffectLog fails the first completion-evidence append, as a process death or a
// transient log error between the effect commit and the append would.
type flakyEffectLog struct {
	*events.Log
	failures int
}

func (l *flakyEffectLog) Append(ctx context.Context, e eventspec.Event) (eventspec.Event, error) {
	if e.Type == revoke.TypeRevocationEffectRecorded && l.failures > 0 {
		l.failures--
		return eventspec.Event{}, errors.New("test: log unavailable")
	}
	return l.Log.Append(ctx, e)
}

// TestC0286EvidenceEventIsAppendedOnRedelivery proves a job whose first evidence append
// failed re-appends the stored evidence when the outbox redelivers it, exactly once, with
// no second effect; a further redelivery adds no duplicate event.
func TestC0286EvidenceEventIsAppendedOnRedelivery(t *testing.T) {
	h := newHarness(t, "revoke_c0286")
	ctx := context.Background()
	c := h.cascade(t)
	flaky := &flakyEffectLog{Log: h.log, failures: 1}
	ex, err := revoke.NewExecutor(flaky, h.core, h.outbox, h.signer,
		revoke.WithExecutorID("test-executor"), revoke.WithClock(func() int64 { return 1_700_000_000 }))
	if err != nil {
		t.Fatal(err)
	}
	h.seedChainCredential(t, tenantA, "c1", "subj", "child", "subj", "cred-1")
	res, err := c.EnqueueDirective(ctx, revoke.Directive{TenantID: tenantA, Subject: "subj", Reason: revoke.ReasonCompromise})
	if err != nil {
		t.Fatal(err)
	}
	cred := credID("cred-1")
	key := revoke.JobIdempotencyKey(res.DirectiveID, cred)
	body, err := revoke.BuildJobPayloadForTest(tenantA, res.DirectiveID, cred, revoke.ReasonCompromise, true)
	if err != nil {
		t.Fatal(err)
	}
	msg := orchestrator.Message{TenantID: tenantA, Destination: revoke.DestinationRevocationJob, IdempotencyKey: key, Payload: body}
	events := func() int {
		n := 0
		if err := h.log.Replay(ctx, 0, func(e eventspec.Event) error {
			if e.Type == revoke.TypeRevocationEffectRecorded && e.TenantID == tenantA {
				n++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := ex.Execute(ctx, msg); err == nil {
		t.Fatal("first delivery should report the failed evidence append")
	}
	if n := events(); n != 0 {
		t.Fatalf("evidence events after the failed append = %d, want 0", n)
	}
	if err := ex.Execute(ctx, msg); err != nil {
		t.Fatalf("redelivery: %v", err)
	}
	if n := events(); n != 1 {
		t.Fatalf("evidence events after the redelivery = %d, want 1 (the heal)", n)
	}
	if err := ex.Execute(ctx, msg); err != nil {
		t.Fatalf("second redelivery: %v", err)
	}
	if n := events(); n != 1 {
		t.Fatalf("evidence events after a further redelivery = %d, want still 1", n)
	}
	if n, err := effectCount(ctx, h, res.DirectiveID); err != nil || n != 1 {
		t.Fatalf("effects = %d %v, want exactly 1", n, err)
	}
}
