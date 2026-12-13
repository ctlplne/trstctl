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
