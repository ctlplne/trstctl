// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// retryingLog is an event log whose first append stores the event and then
// fails, as one does when the request's deadline passes while the broker's
// acknowledgement is read back.
type retryingLog struct {
	failures []error
	attempts []events.Event
	stored   map[string]bool
	ctxErrs  []error
}

func (l *retryingLog) Append(ctx context.Context, e events.Event) (events.Event, error) {
	l.attempts = append(l.attempts, e)
	l.ctxErrs = append(l.ctxErrs, ctx.Err())
	if l.stored == nil {
		l.stored = map[string]bool{}
	}
	l.stored[e.ID] = true // the broker keeps one event per identity
	if len(l.failures) >= len(l.attempts) {
		return events.Event{}, l.failures[len(l.attempts)-1]
	}
	return e, nil
}

// An append that failed after the event was stored is retried once under the
// same identity, detached from the request, so the caller is told that the
// record exists and the log holds it once.
func TestAuditRetriesAnAppendCutShortUnderTheSameIdentity(t *testing.T) {
	log := &retryingLog{failures: []error{context.DeadlineExceeded}}
	ctx, cancel := context.WithCancel(context.Background())
	a := &logAuditor{log: log}
	cancel()
	if err := a.Audit(ctx, "mcp.tool.rest", "tenant", []byte(`{}`)); err != nil {
		t.Fatalf("the record exists, yet the caller is told: %v", err)
	}
	if len(log.attempts) != 2 || log.attempts[0].ID == "" || log.attempts[0].ID != log.attempts[1].ID || len(log.stored) != 1 {
		t.Fatalf("attempts %+v, stored %v", log.attempts, log.stored)
	}
	if log.ctxErrs[1] != nil {
		t.Fatal("the retry ran under the request's cancelled context")
	}
}

// An append that is refused is not retried, and a retry that fails is reported.
func TestAuditDoesNotRetryARefusalAndReportsAFailedRetry(t *testing.T) {
	refused := &retryingLog{failures: []error{events.ErrEventPayloadTooLarge}}
	if err := (&logAuditor{log: refused}).Audit(context.Background(), "x", "tenant", nil); !errors.Is(err, events.ErrEventPayloadTooLarge) || len(refused.attempts) != 1 {
		t.Fatalf("a refused append: %v after %d attempts", err, len(refused.attempts))
	}
	down := &retryingLog{failures: []error{events.ErrPublish, events.ErrPublish}}
	if err := (&logAuditor{log: down}).Audit(context.Background(), "x", "tenant", nil); !errors.Is(err, events.ErrPublish) || len(down.attempts) != 2 {
		t.Fatalf("an unavailable log: %v after %d attempts", err, len(down.attempts))
	}
}
