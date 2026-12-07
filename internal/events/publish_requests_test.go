// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A publish asks the broker for the active stream's name, opens that stream and
// publishes. It no longer opens the stream a second time after the ack: the
// handle resolved before publishing is the one that stays cached, and the
// publish itself carries WithExpectStream(name), so the ack cannot name another
// stream.
func TestPublishToActiveSendsThreeBrokerRequests(t *testing.T) {
	ctx := t.Context()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	first, err := log.Append(ctx, Event{ID: "publish-requests-0", Type: "test.publish-requests", TenantID: "tenant-pub", Data: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	before := log.nc.Stats().OutMsgs
	ack, err := log.publishToActive(ctx, "events.tenant-pub.test.publish-requests", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := log.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := log.nc.Stats().OutMsgs - before; got != 3 {
		t.Fatalf("publishToActive sent %d broker requests; want 3 (stream name, stream open, publish)", got)
	}
	if ack.Sequence <= first.Sequence {
		t.Fatalf("ack sequence %d does not follow %d", ack.Sequence, first.Sequence)
	}
	// The cached handle is still the active stream: a read through it works.
	if _, err := log.stream.GetMsg(ctx, ack.Sequence); err != nil {
		t.Fatalf("cached active stream cannot read the acked message: %v", err)
	}
}

// requestsFor flushes the connection, runs fn and reports how many requests it
// put on the wire.
func requestsFor(t *testing.T, log *Log, fn func()) uint64 {
	t.Helper()
	if err := log.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	before := log.nc.Stats().OutMsgs
	fn()
	if err := log.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return log.nc.Stats().OutMsgs - before
}

// The route memo lives in one ingress read wall's grant. Inside it the broker is
// asked which stream owns events.> once; outside it, and for the first
// resolution of every wall, each resolution is a broker answer.
func TestActiveStreamNameIsAskedOncePerIngressWall(t *testing.T) {
	ctx := t.Context()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(ctx, Event{ID: "route-memo-0", Type: "test.route-memo", TenantID: "tenant-route", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	var outside uint64
	for range 2 {
		outside += requestsFor(t, log, func() {
			if _, err := log.activeStreamName(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	if outside != 2 {
		t.Fatalf("two resolutions outside a wall sent %d requests; want 2", outside)
	}
	var inside, reopened, afterWall uint64
	var staleCtx context.Context
	err = log.WithHistoryRead(ctx, func(wall context.Context) error {
		staleCtx = wall
		for range 3 {
			inside += requestsFor(t, log, func() {
				if _, err := log.activeStreamName(wall); err != nil {
					t.Fatal(err)
				}
			})
		}
		// A wall opened inside this one resolves for itself: opening it is a
		// broker answer (stream route and stream info), never the outer wall's
		// memo.
		reopened = requestsFor(t, log, func() {
			if err := log.WithHistoryRead(wall, func(nested context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if inside != 0 {
		t.Fatalf("three resolutions inside one wall sent %d requests; want 0 (the wall's first resolution was memoized)", inside)
	}
	if reopened != 2 {
		t.Fatalf("opening a nested wall sent %d requests; want 2 (never the outer wall's memo)", reopened)
	}
	// After the wall closes its grant is inactive: the retained context gets a
	// broker answer, not the memo.
	afterWall = requestsFor(t, log, func() {
		if _, err := log.activeStreamName(staleCtx); err != nil {
			t.Fatal(err)
		}
	})
	if afterWall != 1 {
		t.Fatalf("a resolution through a closed wall's context sent %d requests; want 1", afterWall)
	}
}

// An append through the production ingress shape (read wall, observed stream
// head, publication fenced at that head) with a fresh ID: stream route,
// stream info for the head, stream info for the restore check and for the
// publication, and the publication itself. Before the route memo and the
// single head read it sent ten requests, before the fresh-ID skip thirty-one.
func TestFreshIngressAppendSendsFewBrokerRequests(t *testing.T) {
	ctx := t.Context()
	log, err := Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		WithAppendAdmission(func(ctx context.Context, e Event, publish func(context.Context) (Event, error)) (Event, error) {
			var out Event
			err := WithIngressHistoryRead(ctx, func(wall context.Context) error {
				if _, _, err := IngressEventByID(wall, e.ID); err != nil {
					return err
				}
				position, err := IngressObserveAppendStream(wall, e.TenantID)
				if err != nil {
					return err
				}
				out, err = IngressAtStreamPosition(wall, e.TenantID, position, publish)
				return err
			})
			return out, err
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	// The smallest of several appends: a background identity indexer round can
	// only add requests to one sample, never remove them.
	smallest := ^uint64(0)
	for range 5 {
		mintCtx, id := MintEventID(ctx)
		got := requestsFor(t, log, func() {
			if _, err := log.Append(mintCtx, Event{ID: id, Type: "test.ingress-requests", TenantID: "tenant-ingress", Data: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
		})
		smallest = min(smallest, got)
	}
	if smallest > 6 {
		t.Fatalf("a fresh-ID ingress append sent %d broker requests; want at most 6", smallest)
	}
}
