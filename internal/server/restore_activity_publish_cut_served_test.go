// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// publishCut names the point at which a staged tenant append's context is cut
// while its broker publish is in progress.
type publishCut string

const (
	// The context is canceled after the candidate wire is staged and before
	// the publish is sent: the broker never sees the message.
	cutBeforeSend publishCut = "before-send"
	// The broker stored the message, but the caller never read a usable ack
	// (modeled at the admission seam: the real publish completes, the caller is
	// told it failed with a deadline).
	cutAckLost publishCut = "sent-ack-lost"
	// The caller read the ack and the context is canceled before the staged SQL
	// settles and commits.
	cutAfterAck publishCut = "after-ack"
	// The broker refuses a stale expected stream position before storing
	// the event. The log retries the same append with a fresh observation.
	cutFirstFence publishCut = "first-fence"
	// The background reader of the log applies the event in full before the caller, held up
	// after the ack, closes its own start of that projection.
	readerFirst publishCut = "reader-first"
	// Somebody closes the caller's start of the projection after the ack.
	startClosed publishCut = "start-closed"
)

// advanceHead, when set, runs after the publish has failed and before the
// admission looks at the log: another writer moving the stream head.
type cutTokens struct {
	Kind, Lane, Phase string
}

// publishCutHarness opens an event log whose staged admission is the
// production one, wrapped only to cut the append context at one point.
type publishCutHarness struct {
	h             *servedHarness
	log           *events.Log
	projector     *projections.Projector
	cancel        context.CancelFunc
	ctx           context.Context
	fenceAttempts int
}

func newPublishCutHarness(t *testing.T, cut publishCut) *publishCutHarness {
	t.Helper()
	h := newOperatingServedHarness(t, config.Protocols{})
	c := &publishCutHarness{h: h}
	c.ctx, c.cancel = context.WithCancel(t.Context())
	t.Cleanup(c.cancel)
	runtime := &eventProtectionRuntime{}
	base := restoreEventIngressAdmissionWithCustody(h.store,
		func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector)
	admission := func(ctx context.Context, event events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		return base(ctx, event, func(pctx context.Context) (events.Event, error) {
			switch cut {
			case cutFirstFence:
				c.fenceAttempts++
				if c.fenceAttempts == 1 {
					return events.Event{}, events.ErrAppendPositionChanged
				}
				return publish(pctx)
			case cutAckLost:
				if _, err := publish(pctx); err != nil {
					return events.Event{}, err
				}
				c.cancel()
				return events.Event{}, fmt.Errorf("events: append: %w: %w", events.ErrPublish, context.DeadlineExceeded)
			case cutAfterAck:
				out, err := publish(pctx)
				c.cancel()
				return out, err
			case readerFirst:
				out, err := publish(pctx)
				if err != nil {
					return out, err
				}
				return out, c.projector.Apply(context.Background(), out)
			case startClosed:
				out, err := publish(pctx)
				if err != nil {
					return out, err
				}
				_, err = h.store.SystemPool().Exec(context.Background(),
					`UPDATE trstctl_recovery.restore_activity_tokens SET phase='terminal', terminal_at=now()
					  WHERE tenant_id=$1 AND event_id=$2 AND lane='command-apply'`, h.tenant, out.ID)
				return out, err
			default:
				return publish(pctx)
			}
		})
	}
	options := []events.OpenOption{events.WithRequiredAppendAdmission(), events.WithAppendAdmission(admission)}
	if cut == cutBeforeSend {
		options = append(options, events.WithIngressWireStage(func(context.Context, events.Event, string) error {
			c.cancel()
			return nil
		}))
	}
	log, err := events.Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	c.log = log
	c.projector = projections.New(h.store, projections.WithCanonicalEventSource(log))
	runtime.attachAdmissionProjector(c.projector)
	return c
}

func (c *publishCutHarness) event(t *testing.T) events.Event {
	t.Helper()
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: uuid.NewString(), Name: "Cut route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	return events.Event{ID: uuid.NewString(), Time: time.Now().UTC(), SchemaVersion: 1,
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: c.h.tenant, Data: data}
}

func (c *publishCutHarness) tokens(t *testing.T, eventID string) []cutTokens {
	t.Helper()
	rows, err := c.h.store.SystemPool().Query(context.Background(),
		`SELECT activity_kind, lane, phase FROM trstctl_recovery.restore_activity_tokens
		 WHERE tenant_id=$1 AND event_id=$2 ORDER BY activity_kind, lane, phase`, c.h.tenant, eventID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []cutTokens
	for rows.Next() {
		var tk cutTokens
		if err := rows.Scan(&tk.Kind, &tk.Lane, &tk.Phase); err != nil {
			t.Fatal(err)
		}
		out = append(out, tk)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (c *publishCutHarness) started(t *testing.T) int {
	t.Helper()
	var n int
	if err := c.h.store.SystemPool().QueryRow(context.Background(),
		`SELECT count(*) FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND phase='started'`,
		c.h.tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (c *publishCutHarness) appendCut(t *testing.T, e events.Event, inTx bool) error {
	t.Helper()
	if !inTx {
		_, err := c.log.Append(c.ctx, e)
		return err
	}
	return c.h.store.WithTenantEvent(c.ctx, c.h.tenant, func(eventCtx context.Context, _ pgx.Tx) error {
		_, err := c.log.Append(eventCtx, e)
		return err
	})
}

func (c *publishCutHarness) inLog(t *testing.T, id string) bool {
	t.Helper()
	_, found, err := c.log.EventByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func wantTokens(t *testing.T, got []cutTokens, want ...cutTokens) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("tokens = %+v; want %+v", got, want)
	}
}

var (
	tokIngressStarted  = cutTokens{"ingress", "event-append", "started"}
	tokIngressTerminal = cutTokens{"ingress", "event-append", "terminal"}
	tokProjStarted     = cutTokens{"projection", "command-apply", "started"}
)

func testRestoreMarker() store.RestoreMarker {
	return store.RestoreMarker{OperationID: uuid.NewString(), ArtifactSHA256: strings.Repeat("a", 64),
		EventHistorySHA256: strings.Repeat("b", 64), EventCut: 1, DeploymentID: uuid.NewString()}
}

// The proof's three outcomes, driven through a real durable ingress start so
// the tokens show what each settles.
func TestStagedPublishProofOutcomes(t *testing.T) {
	boom := errors.New("publish not acknowledged")
	for _, tc := range []struct {
		name    string
		head    uint64
		headErr error
		found   bool
		foundID string
		lookErr error
		// resend and lookups: the quiet-stream branch (absent, head == fence).
		resend     events.StagedPublishResend
		resendErr  error
		foundAfter bool // the lookup after a fence-refused re-send finds the event
		want       []cutTokens
	}{
		{name: "absent and head advanced settles as no effect", head: 11, want: []cutTokens{tokIngressTerminal}},
		{name: "quiet stream, re-send acknowledged, completes ingress", head: 10,
			resend: events.StagedPublishInLog, want: []cutTokens{tokIngressTerminal}},
		{name: "quiet stream, re-send fence-refused and absent settles as no effect", head: 10,
			resend: events.StagedPublishFenceRefused, want: []cutTokens{tokIngressTerminal}},
		{name: "quiet stream, re-send fence-refused and present completes ingress", head: 10,
			resend: events.StagedPublishFenceRefused, foundAfter: true, want: []cutTokens{tokIngressTerminal}},
		{name: "quiet stream, re-send error stays open", head: 10, resendErr: boom, want: []cutTokens{tokIngressStarted}},
		{name: "quiet stream, re-send unusable answer stays open", head: 10, want: []cutTokens{tokIngressStarted}},
		{name: "head unreadable stays open", headErr: boom, want: []cutTokens{tokIngressStarted}},
		{name: "lookup failure stays open", head: 11, lookErr: boom, want: []cutTokens{tokIngressStarted}},
		{name: "present completes ingress only", head: 10, found: true, want: []cutTokens{tokIngressTerminal}},
		{name: "same id other identity stays open", head: 11, found: true, foundID: "other", want: []cutTokens{tokIngressStarted}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newPublishCutHarness(t, cutAfterAck)
			e := c.event(t)
			err := c.h.store.WithTenantEvent(context.Background(), c.h.tenant, func(ctx context.Context, _ pgx.Tx) error {
				return c.h.store.WithRestoreEventIngress(ctx, c.h.tenant, e.ID, e.Type, func(ingress context.Context) error {
					lookups := 0
					return proveStagedPublishOutcome(ingress, e, 10, boom,
						func(context.Context) (uint64, error) { return tc.head, tc.headErr },
						func(context.Context) (events.Event, bool, error) {
							lookups++
							found := e
							if tc.foundID != "" {
								found.Type = tc.foundID
							}
							if lookups > 1 {
								return found, tc.foundAfter, nil
							}
							return found, tc.found, tc.lookErr
						},
						func(context.Context) (events.StagedPublishResend, error) {
							return tc.resend, tc.resendErr
						})
				})
			})
			if !errors.Is(err, boom) {
				t.Fatalf("error = %v; want the publish error preserved", err)
			}
			wantTokens(t, c.tokens(t, e.ID), tc.want...)
		})
	}
}

func TestStagedAppendLostFenceCommitsRetryInProducerTransaction(t *testing.T) {
	c := newPublishCutHarness(t, cutFirstFence)
	e := c.event(t)
	var policy projections.NotificationRoutingPolicyUpserted
	if err := json.Unmarshal(e.Data, &policy); err != nil {
		t.Fatal(err)
	}
	before, err := c.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = c.appendCut(t, e, true)
	if err != nil || c.fenceAttempts != 2 {
		t.Fatalf("borrowed append after one lost fence: attempts=%d, published=%t, err=%v", c.fenceAttempts, c.inLog(t, e.ID), err)
	}
	after, err := c.log.LastSequence(t.Context())
	if err != nil || after != before+1 || !c.inLog(t, e.ID) {
		t.Fatalf("expected one canonical event, head moved from %d to %d: %v", before, after, err)
	}
	got, err := c.h.store.GetNotificationRoutingPolicy(t.Context(), e.TenantID, policy.ID)
	if err != nil || got.Name != policy.Name {
		t.Fatalf("committed policy name = %q, want %q: %v", got.Name, policy.Name, err)
	}
	for _, token := range c.tokens(t, e.ID) {
		if token.Phase == "started" {
			t.Fatalf("unsettled recovery activity after successful retry: %+v", token)
		}
	}
}

// An audit entry has no read model, so its append leaves nothing in the caller's transaction
// and nothing makes the reader of the log wait for it. On a busy server the reader is
// sometimes first and closes the caller's start of the projection. The entry is written and
// applied then, and the caller goes on: a policy decision must not be answered with "audit
// unavailable".
func TestAppendGoesOnWhenTheReaderAppliedItsAuditEntryFirst(t *testing.T) {
	c := newPublishCutHarness(t, readerFirst)
	for _, inTx := range []bool{false, true} {
		e := events.Event{ID: uuid.NewString(), Time: time.Now().UTC(), SchemaVersion: 1,
			Type: "policy.decision", TenantID: c.h.tenant, Data: []byte(`{"action":"issue","allow":true}`)}
		if err := c.appendCut(t, e, inTx); err != nil {
			t.Fatalf("append (inside a command's transaction: %t) = %v; want nil, the reader applied the entry", inTx, err)
		}
		if !c.inLog(t, e.ID) {
			t.Fatal("the entry is not in the log")
		}
	}
	// The session finishes the bookkeeping of its append beside the caller.
	for deadline := time.Now().Add(10 * time.Second); c.started(t) != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("starts left open = %d; want 0", c.started(t))
		}
	}
	if err := c.h.store.BeginFullRestore(context.Background(), testRestoreMarker()); err != nil {
		t.Fatalf("BeginFullRestore after both appends = %v; want nil", err)
	}
}

// An event with a read model is staged in the caller's transaction, which holds the lock that
// the reader of the log waits for. A start that somebody closed all the same is a reason to
// stop: the caller must not commit a projection that may stand already.
func TestStagedAppendStopsWhenItsStartWasClosed(t *testing.T) {
	c := newPublishCutHarness(t, startClosed)
	e := c.event(t)
	var routing projections.NotificationRoutingPolicyUpserted
	if err := json.Unmarshal(e.Data, &routing); err != nil {
		t.Fatal(err)
	}
	if err := c.appendCut(t, e, false); !errors.Is(err, store.ErrRestoreActivityUnresolved) {
		t.Fatalf("append = %v; want ErrRestoreActivityUnresolved", err)
	}
	if _, err := c.h.store.GetNotificationRoutingPolicy(t.Context(), e.TenantID, routing.ID); err == nil {
		t.Fatal("the staged projection was committed")
	}
}

// A publish cut before it was sent, on a quiet stream: nothing else moves the
// head, so absence alone proves nothing. The same publish is re-sent once on a
// detached context; the broker stores it, the ingress start completes,
// canonical replay settles the projection start, and a full restore proceeds.
func TestStagedAppendCutBeforeSendOnQuietStreamResolvesByResend(t *testing.T) {
	c := newPublishCutHarness(t, cutBeforeSend)
	e := c.event(t)
	if err := c.appendCut(t, e, false); err == nil {
		t.Fatal("cut append succeeded")
	}
	got, found, err := c.log.EventByID(context.Background(), e.ID)
	if err != nil || !found {
		t.Fatalf("event in log after re-send = %t, %v; want true", found, err)
	}
	wantTokens(t, c.tokens(t, e.ID), tokIngressTerminal, tokProjStarted)
	if err := c.projector.Apply(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if n := c.started(t); n != 0 {
		t.Fatalf("started tokens after canonical replay = %d; want 0", n)
	}
	if err := c.h.store.BeginFullRestore(context.Background(), testRestoreMarker()); err != nil {
		t.Fatalf("BeginFullRestore after the cut resolved = %v; want nil", err)
	}
}

// When the re-send cannot be performed the start stays open and a full
// restore keeps refusing (fail closed).
func TestStagedAppendCutResendErrorKeepsRestoreRefused(t *testing.T) {
	c := newPublishCutHarness(t, cutBeforeSend)
	e := c.event(t)
	boom := errors.New("publish not acknowledged")
	err := c.h.store.WithTenantEvent(context.Background(), c.h.tenant, func(ctx context.Context, _ pgx.Tx) error {
		return c.h.store.WithRestoreEventIngress(ctx, c.h.tenant, e.ID, e.Type, func(ingress context.Context) error {
			// No publish was staged in this scope, so the re-send is unavailable.
			return proveStagedPublishOutcome(ingress, e, 10, boom,
				func(context.Context) (uint64, error) { return 10, nil },
				func(context.Context) (events.Event, bool, error) { return events.Event{}, false, nil },
				func(ctx context.Context) (events.StagedPublishResend, error) {
					return events.IngressResendStagedPublish(ctx, e.ID, events.AppendStreamPosition{})
				})
		})
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v; want the publish error preserved", err)
	}
	wantTokens(t, c.tokens(t, e.ID), tokIngressStarted)
	if c.inLog(t, e.ID) {
		t.Fatal("event reached the log")
	}
	if err := c.h.store.BeginFullRestore(context.Background(), testRestoreMarker()); !errors.Is(err, store.ErrRestoreActivityUnresolved) {
		t.Fatalf("BeginFullRestore with an unresolved activity = %v; want ErrRestoreActivityUnresolved", err)
	}
}

// The broker stored the message but the caller lost the ack. The ingress start
// completes; the projection start waits for canonical replay, which settles it.
func TestStagedAppendCutAckLostCompletesIngressAndReplaySettlesRest(t *testing.T) {
	for _, inTx := range []bool{false, true} {
		t.Run(fmt.Sprintf("tx=%t", inTx), func(t *testing.T) {
			c := newPublishCutHarness(t, cutAckLost)
			e := c.event(t)
			if err := c.appendCut(t, e, inTx); err == nil {
				t.Fatal("cut append succeeded")
			}
			got, found, err := c.log.EventByID(context.Background(), e.ID)
			if err != nil || !found {
				t.Fatalf("event in log = %t, %v; want true", found, err)
			}
			wantTokens(t, c.tokens(t, e.ID), tokIngressTerminal, tokProjStarted)
			if err := c.projector.Apply(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			if n := c.started(t); n != 0 {
				t.Fatalf("started tokens after canonical replay = %d; want 0", n)
			}
		})
	}
}

// The ack was read and the context ended before the SQL commit: the ingress
// start is terminal and replay settles the projection start.
func TestStagedAppendCutAfterAckSettlesThroughReplay(t *testing.T) {
	c := newPublishCutHarness(t, cutAfterAck)
	e := c.event(t)
	if err := c.appendCut(t, e, false); err == nil {
		t.Fatal("cut append succeeded")
	}
	got, found, err := c.log.EventByID(context.Background(), e.ID)
	if err != nil || !found {
		t.Fatalf("event in log = %t, %v; want true", found, err)
	}
	wantTokens(t, c.tokens(t, e.ID), tokIngressTerminal, tokProjStarted)
	if err := c.projector.Apply(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if n := c.started(t); n != 0 {
		t.Fatalf("started tokens after canonical replay = %d; want 0", n)
	}
}
