// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestIngressPositionRefusalKeepsPublicationAndCleanupErrorsDistinct(t *testing.T) {
	if !errors.Is(errPublishPositionChanged, ErrPublish) || !errors.Is(errPublishPositionChanged, ErrAppendPositionChanged) {
		t.Fatal("broker refusal lost its publication or position identity")
	}
	for _, err := range []error{ErrAppendPositionChanged, errPublishPositionChanged} {
		if !IsOnlyAppendPositionChanged(err) {
			t.Fatalf("sole position conflict was not recognized: %v", err)
		}
		if IsOnlyAppendPositionChanged(errors.Join(err, context.DeadlineExceeded)) {
			t.Fatal("a separate failure alongside a conflict cannot be cleared by retry")
		}
	}
}

// The production ingress fences each staged event on the stream head it
// observed. Another writer that appends between that observation and the
// publish refuses the fenced publish before the broker stores it, so Append
// re-runs the admission with the same event instead of handing the caller a
// spurious failure (seen in CI as a 500 on ordinary writes and as refused PAM
// sessions). A caller that fenced the append on its own observation is still
// refused at once.
func TestAppendRetriesIngressFenceLostToAnotherWriter(t *testing.T) {
	ctx := t.Context()
	const tenantID = "11111111-1111-4111-8111-111111111111"
	var stale AppendStreamPosition
	targetAttempts, fencedAttempts := 0, 0
	log, err := Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		WithRequiredAppendAdmission(),
		WithAppendAdmission(func(admitted context.Context, event Event,
			publish func(context.Context) (Event, error),
		) (Event, error) {
			observed, err := IngressObserveAppendStream(admitted, tenantID)
			if err != nil {
				return Event{}, err
			}
			switch event.Type {
			case "fixture.first":
				stale = observed
			case "fixture.target":
				targetAttempts++
				if targetAttempts <= 3 {
					// Another writer appended after this observation.
					observed = stale
				}
			case "fixture.fenced":
				fencedAttempts++
				return publish(admitted)
			}
			return IngressAtStreamPosition(admitted, tenantID, observed, publish)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()

	if _, err := log.Append(ctx, Event{TenantID: tenantID, Type: "fixture.first"}); err != nil {
		t.Fatal(err)
	}
	second, err := log.Append(ctx, Event{TenantID: tenantID, Type: "fixture.second"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := log.Append(ctx, Event{TenantID: tenantID, Type: "fixture.target"})
	if err != nil {
		t.Fatalf("append that lost the ingress fence to another writer: %v", err)
	}
	if targetAttempts != 4 {
		t.Fatalf("admission attempts = %d, want 3 refused fences and one publish", targetAttempts)
	}
	if target.Sequence != second.Sequence+1 {
		t.Fatalf("target stored at %d, want exactly once at %d", target.Sequence, second.Sequence+1)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != target.Sequence {
		t.Fatalf("head after retried append = %d, %v; want %d", head, err, target.Sequence)
	}

	// The caller's own fence on a stale observation is not retried.
	if _, err := log.AppendAtStreamPosition(ctx, Event{TenantID: tenantID, Type: "fixture.fenced"}, stale); !errors.Is(err, ErrAppendPositionChanged) {
		t.Fatalf("caller-fenced append on a stale position: %v", err)
	}
	if fencedAttempts != 1 {
		t.Fatalf("caller-fenced append admitted %d times, want 1", fencedAttempts)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != target.Sequence {
		t.Fatalf("head after refused caller-fenced append = %d, %v", head, err)
	}
}

// A caller that fenced its append on one subject is refused only when that subject has
// moved. An event on any other subject, of this tenant or another, moves the stream the
// ingress fences on and nothing the caller observed.
func TestSubjectFencedAppendIsRefusedOnlyWhenItsSubjectMoved(t *testing.T) {
	ctx := t.Context()
	const tenantID, otherTenant = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	var log *Log
	attempts, landsFirst := 0, Event{}
	log, err := Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		WithRequiredAppendAdmission(),
		WithAppendAdmission(func(admitted context.Context, event Event,
			publish func(context.Context) (Event, error),
		) (Event, error) {
			observed, err := IngressObserveAppendStream(admitted, event.TenantID)
			if err != nil {
				return Event{}, err
			}
			if event.Type == "fixture.fenced" && landsFirst.Type != event.Type || event.ID == "caller" {
				attempts++
				if attempts == 1 {
					// Another writer appends between this observation and the publish.
					if _, err := log.Append(ctx, landsFirst); err != nil {
						return Event{}, err
					}
				}
			}
			return IngressAtStreamPosition(admitted, event.TenantID, observed, publish)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if _, err := log.Append(ctx, Event{TenantID: tenantID, Type: "fixture.first"}); err != nil {
		t.Fatal(err)
	}

	for _, unrelated := range []Event{
		{TenantID: tenantID, Type: "fixture.unrelated"},
		{TenantID: otherTenant, Type: "fixture.fenced.elsewhere"},
	} {
		attempts, landsFirst = 0, unrelated
		position, err := log.ObserveAppendSubject(ctx, tenantID, "fixture.fenced")
		if err != nil {
			t.Fatal(err)
		}
		before, err := log.LastSequence(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := log.AppendAtSubjectPosition(ctx, Event{TenantID: tenantID, Type: "fixture.fenced"}, position)
		if err != nil {
			t.Fatalf("an unrelated %s refused the append: %v", unrelated.Type, err)
		}
		if attempts != 2 || stored.Sequence != before+2 {
			t.Fatalf("after an unrelated %s: %d attempts, stored at %d; want 2 attempts and %d", unrelated.Type, attempts, stored.Sequence, before+2)
		}
	}

	attempts, landsFirst = 0, Event{TenantID: tenantID, Type: "fixture.fenced"}
	position, err := log.ObserveAppendSubject(ctx, tenantID, "fixture.fenced")
	if err != nil {
		t.Fatal(err)
	}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.AppendAtSubjectPosition(ctx, Event{ID: "caller", TenantID: tenantID, Type: "fixture.fenced"}, position); !errors.Is(err, ErrAppendPositionChanged) {
		t.Fatalf("append after its own subject moved = %v, want ErrAppendPositionChanged", err)
	}
	if head, err := log.LastSequence(ctx); err != nil || attempts != 1 || head != before+1 {
		t.Fatalf("after its own subject moved: %d attempts, head %d (%v); want 1 attempt and only the other writer's event at %d", attempts, head, err, before+1)
	}
}
