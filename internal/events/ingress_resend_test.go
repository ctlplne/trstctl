// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

type resendResult struct {
	outcome  StagedPublishResend
	err      error
	position AppendStreamPosition
	called   bool
}

// openResendLog opens a log whose admission observes the head, fences the
// publish on it, and, if the publish fails, tries to re-send it. beforeResend
// runs between the failed publish and the re-send (another writer, say).
func openResendLog(t *testing.T, tenantID string, cancelAtWire context.CancelFunc,
	beforeResend func(context.Context), res *resendResult,
) *Log {
	t.Helper()
	opts := []OpenOption{
		WithRequiredAppendAdmission(),
		WithAppendAdmission(func(admitted context.Context, event Event,
			publish func(context.Context) (Event, error),
		) (Event, error) {
			if event.Type == "fixture.other" {
				return IngressAtStreamPosition(admitted, tenantID, mustObserve(t, admitted, tenantID), publish)
			}
			position := mustObserve(t, admitted, tenantID)
			out, err := IngressAtStreamPosition(admitted, tenantID, position, publish)
			if err == nil {
				return out, nil
			}
			if beforeResend != nil {
				beforeResend(admitted)
			}
			res.called, res.position = true, position
			res.outcome, res.err = IngressResendStagedPublish(admitted, event.ID, position)
			return Event{}, err
		}),
	}
	if cancelAtWire != nil {
		opts = append(opts, WithIngressWireStage(func(context.Context, Event, string) error {
			cancelAtWire()
			return nil
		}))
	}
	log, err := Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func mustObserve(t *testing.T, ctx context.Context, tenantID string) AppendStreamPosition {
	t.Helper()
	p, err := IngressObserveAppendStream(ctx, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const resendTenant = "11111111-1111-4111-8111-111111111111"

// A publish cut before it was sent, on a quiet stream, is stored by the
// re-send.
func TestIngressResendAfterCutBeforeSendStoresOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var res resendResult
	log := openResendLog(t, resendTenant, cancel, nil, &res)
	e := Event{ID: "11111111-2222-4333-8444-555555555555", TenantID: resendTenant, Type: "fixture.cut"}
	if _, err := log.Append(ctx, e); err == nil {
		t.Fatal("cut append succeeded")
	}
	if !res.called || res.err != nil || res.outcome != StagedPublishInLog {
		t.Fatalf("resend = %+v; want acknowledged", res)
	}
	if _, found, err := log.EventByID(t.Context(), e.ID); err != nil || !found {
		t.Fatalf("event in log = %t, %v", found, err)
	}
	if head, _ := log.LastSequence(t.Context()); head != res.position.Sequence()+1 {
		t.Fatalf("head = %d; want exactly one store at %d", head, res.position.Sequence()+1)
	}
}

// The broker stored the message and the caller lost the ack: the re-send is
// answered as a duplicate or refused by the fence (the broker may check either
// first), and the caller's lookup finds the event; nothing is stored twice.
func TestIngressResendAfterSentAckLostIsDuplicate(t *testing.T) {
	var res resendResult
	log := openResendLog(t, resendTenant, nil, nil, &res)
	log.publishAfterSendTestHook = func(context.Context) error { return context.DeadlineExceeded }
	e := Event{ID: "11111111-2222-4333-8444-555555555556", TenantID: resendTenant, Type: "fixture.lost"}
	if _, err := log.Append(t.Context(), e); !errors.Is(err, ErrPublish) {
		t.Fatalf("append = %v; want publish error", err)
	}
	if !res.called || res.err != nil ||
		(res.outcome != StagedPublishInLog && res.outcome != StagedPublishFenceRefused) {
		t.Fatalf("resend = %+v; want duplicate or fence-refused", res)
	}
	if _, found, err := log.EventByID(t.Context(), e.ID); err != nil || !found {
		t.Fatalf("event in log = %t, %v", found, err)
	}
	if head, _ := log.LastSequence(t.Context()); head != res.position.Sequence()+1 {
		t.Fatalf("head = %d; want a single store at %d", head, res.position.Sequence()+1)
	}
}

// Another writer moved the head past the fence while the original was never
// sent: the re-send is refused by the fence and the event stays absent for good.
func TestIngressResendRefusedByFenceLeavesEventAbsent(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var res resendResult
	var log *Log
	log = openResendLog(t, resendTenant, cancel, func(context.Context) {
		if _, err := log.Append(t.Context(), Event{TenantID: resendTenant, Type: "fixture.other"}); err != nil {
			t.Error(err)
		}
	}, &res)
	e := Event{ID: "11111111-2222-4333-8444-555555555557", TenantID: resendTenant, Type: "fixture.fenced"}
	if _, err := log.Append(ctx, e); err == nil {
		t.Fatal("cut append succeeded")
	}
	if !res.called || res.err != nil || res.outcome != StagedPublishFenceRefused {
		t.Fatalf("resend = %+v; want refused by the fence", res)
	}
	if _, found, err := log.EventByID(t.Context(), e.ID); err != nil || found {
		t.Fatalf("event in log = %t, %v; want absent", found, err)
	}
	if head, _ := log.LastSequence(t.Context()); head != res.position.Sequence()+1 {
		t.Fatalf("head = %d; want only the other writer's event", head)
	}
}

// The primitive is scoped: outside an admission, for another event ID or for
// another position it refuses without sending anything.
func TestIngressResendRefusesOutOfScopeUse(t *testing.T) {
	if _, err := IngressResendStagedPublish(t.Context(), "x", AppendStreamPosition{}); !errors.Is(err, ErrAppendAdmissionUnavailable) {
		t.Fatalf("outside admission = %v", err)
	}
	var res resendResult
	log := openResendLog(t, resendTenant, nil, func(ctx context.Context) {
		e := "11111111-2222-4333-8444-555555555558"
		if _, err := IngressResendStagedPublish(ctx, "someone-else", res.position); !errors.Is(err, ErrAppendAdmissionUnavailable) {
			t.Errorf("other event id = %v", err)
		}
		stale := mustObserve(t, ctx, resendTenant)
		stale.sequence++
		if _, err := IngressResendStagedPublish(ctx, e, stale); !errors.Is(err, ErrAppendAdmissionUnavailable) {
			t.Errorf("other position = %v", err)
		}
	}, &res)
	log.publishAfterSendTestHook = func(context.Context) error { return context.DeadlineExceeded }
	e := Event{ID: "11111111-2222-4333-8444-555555555558", TenantID: resendTenant, Type: "fixture.scope"}
	_, _ = log.Append(t.Context(), e)
	if head, _ := log.LastSequence(t.Context()); head != 1 {
		t.Fatalf("head = %d; want the single original store", head)
	}
}
