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
)

// advanceHead, when set, runs after the publish has failed and before the
// admission looks at the log: another writer moving the stream head.
type cutTokens struct {
	Kind, Lane, Phase string
}

// publishCutHarness opens an event log whose staged admission is the
// production one, wrapped only to cut the append context at one point.
type publishCutHarness struct {
	h         *servedHarness
	log       *events.Log
	projector *projections.Projector
	cancel    context.CancelFunc
	ctx       context.Context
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
		want    []cutTokens
	}{
		{name: "absent and head advanced settles as no effect", head: 11, want: []cutTokens{tokIngressTerminal}},
		{name: "absent and head unchanged stays open", head: 10, want: []cutTokens{tokIngressStarted}},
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
					return proveStagedPublishOutcome(ingress, e, 10, boom,
						func(context.Context) (uint64, error) { return tc.head, tc.headErr },
						func(context.Context) (events.Event, bool, error) {
							found := e
							if tc.foundID != "" {
								found.Type = tc.foundID
							}
							return found, tc.found, tc.lookErr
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

// With nothing to prove the message was never sent, the starts must stay open
// and a full restore must refuse while they do.
func TestStagedAppendCutUnprovableAbsenceKeepsRestoreRefused(t *testing.T) {
	c := newPublishCutHarness(t, cutBeforeSend)
	e := c.event(t)
	if err := c.appendCut(t, e, false); err == nil {
		t.Fatal("cut append succeeded")
	}
	if c.inLog(t, e.ID) {
		t.Fatal("event reached the log")
	}
	wantTokens(t, c.tokens(t, e.ID), tokIngressStarted, tokProjStarted)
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
