// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A publish outside an append's read wall opens the stream this process last
// used, whose own configuration says whether it still owns events.>, and
// publishes. It asks who owns the subject only if that stream does not, and it
// does not open the stream again after the ack: the publish carries
// WithExpectStream(name), so the ack cannot name another stream.
func TestPublishToActiveSendsTwoBrokerRequests(t *testing.T) {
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
	if got := log.nc.Stats().OutMsgs - before; got != 2 {
		t.Fatalf("publishToActive sent %d broker requests; want 2 (stream open, publish)", got)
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
		// broker answer about the stream and its route, never the outer wall's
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
	if reopened != 1 {
		t.Fatalf("opening a nested wall sent %d requests; want 1 (never the outer wall's memo)", reopened)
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
// head, publication fenced at that head) with a fresh ID: the stream's route and
// restore state when the wall opens, its head for the fence, and the publication
// itself, which names the stream the wall proved. It once sent thirty-one.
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
	if smallest > 3 {
		t.Fatalf("a fresh-ID ingress append sent %d broker requests; want at most 3", smallest)
	}
}

// The stream this process last used proves the route only while it is configured
// for exactly events.>. Once another stream takes that subject, the next
// resolution finds the new owner, and never answers with the old one.
func TestAMovedRouteIsNotConfirmedByTheOldStream(t *testing.T) {
	ctx := t.Context()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	oldName, stream, err := log.resolveActiveStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sent := requestsFor(t, log, func() {
		if name, _, err := log.resolveActiveStream(ctx); err != nil || name != oldName {
			t.Fatalf("resolved %q, %v; want %q", name, err, oldName)
		}
	}); sent != 1 {
		t.Errorf("confirming an unchanged route sent %d requests, want 1", sent)
	}
	parked := stream.CachedInfo().Config
	parked.Subjects = []string{"parked.>"}
	if _, err := log.js.UpdateStream(ctx, parked); err != nil {
		t.Fatal(err)
	}
	if _, _, err := log.resolveActiveStream(ctx); err == nil {
		t.Fatal("a stream that no longer owns events.> was still taken for the active one")
	}
	next := parked
	next.Name, next.Subjects = "TRSTCTL_NEXT_OWNER", []string{subjectFilter}
	if _, err := log.js.CreateStream(ctx, next); err != nil {
		t.Fatal(err)
	}
	if name, _, err := log.resolveActiveStream(ctx); err != nil || name != next.Name {
		t.Fatalf("resolved %q, %v; want the new owner", name, err)
	}

	// A source that serves events.> among other subjects is always looked up by
	// subject, without asking the stream first.
	next.Subjects = []string{subjectFilter, "other.>"}
	if _, err := log.js.UpdateStream(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, _, err := log.resolveActiveStream(ctx); err != nil {
		t.Fatal(err)
	}
	if sent := requestsFor(t, log, func() {
		if name, _, err := log.resolveActiveStream(ctx); err != nil || name != next.Name {
			t.Fatalf("resolved %q, %v; want %q", name, err, next.Name)
		}
	}); sent != 2 {
		t.Errorf("looking up a shared source sent %d requests, want 2", sent)
	}
}

// Inside one read wall a second lookup of an identity that was absent is a single
// question: is the log still where it was. An event appended since, whoever appended
// it, sends the lookup through the index again, and one with that ID is found.
func TestAnAbsentIdentityIsLookedUpOncePerState(t *testing.T) {
	ctx := t.Context()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	add := func(id string) {
		t.Helper()
		if _, err := log.Append(ctx, Event{ID: id, Type: "test.absent", TenantID: "tenant-absent", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	add("first")
	const id = "looked-for"
	if err := log.WithHistoryRead(ctx, func(outer context.Context) error {
		lookup := func(wall context.Context, want bool) uint64 {
			t.Helper()
			return requestsFor(t, log, func() {
				if _, found, err := log.EventByID(wall, id); err != nil || found != want {
					t.Fatalf("found=%t, %v; want %t", found, err, want)
				}
			})
		}
		lookup(outer, false)
		if sent := lookup(outer, false); sent != 1 {
			t.Errorf("a second lookup sent %d requests, want 1", sent)
		}
		if err := log.WithHistoryRead(outer, func(inner context.Context) error {
			if sent := lookup(inner, false); sent != 1 {
				t.Errorf("a lookup in a wall inside this one sent %d requests, want 1", sent)
			}
			return nil
		}); err != nil {
			return err
		}
		add("another")
		if sent := lookup(outer, false); sent < 3 {
			t.Errorf("a lookup after an append sent only %d requests", sent)
		}
		add(id)
		lookup(outer, true)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
