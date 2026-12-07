// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// ingressLookupLog opens a log whose append admission behaves like the
// production ingress for the duplicate check: it asks IngressEventByID for the
// candidate's ID before it lets the publication run, and records the answers.
type ingressLookupLog struct {
	*Log
	found    []bool
	failures int // admission attempts that fail with a stale stream-position fence
}

func openIngressLookupLog(t *testing.T) *ingressLookupLog {
	t.Helper()
	out := &ingressLookupLog{}
	log, err := Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		WithAppendAdmission(func(ctx context.Context, e Event, publish func(context.Context) (Event, error)) (Event, error) {
			_, found, err := IngressEventByID(ctx, e.ID)
			if err != nil {
				return Event{}, err
			}
			out.found = append(out.found, found)
			if out.failures > 0 {
				out.failures--
				return Event{}, ErrAppendPositionChanged
			}
			return publish(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	out.Log = log
	return out
}

func (l *ingressLookupLog) lookups() uint64 { return l.eventIDLookups.Load() }

func TestFreshEventIDSkipsTheRetainedLookup(t *testing.T) {
	log := openIngressLookupLog(t)
	ctx := t.Context()

	// An ID the log mints itself (the caller left it empty) is fresh.
	before := log.lookups()
	if _, err := log.Append(ctx, Event{Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if got := log.lookups() - before; got != 0 {
		t.Fatalf("a log-minted ID made %d retained lookups; want 0", got)
	}

	// An ID drawn by MintEventID is fresh for the one append that carries it.
	mintCtx, id := MintEventID(ctx)
	before = log.lookups()
	first, err := log.Append(mintCtx, Event{ID: id, Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got := log.lookups() - before; got != 0 {
		t.Fatalf("a minted ID made %d retained lookups; want 0", got)
	}
	if first.ID != id {
		t.Fatalf("append returned id %q, want the minted %q", first.ID, id)
	}

	// The token is single use: replaying the same ID with the same context
	// looks the ID up, finds the first event and resolves to it.
	before = log.lookups()
	log.found = nil
	again, err := log.Append(mintCtx, Event{ID: id, Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(log.found) != 1 || !log.found[0] {
		t.Fatalf("replayed minted ID: admission saw found=%v, want [true]", log.found)
	}
	if log.lookups()-before == 0 {
		t.Fatal("a replayed minted ID skipped the retained lookup")
	}
	if again.Sequence != first.Sequence || again.ID != first.ID {
		t.Fatalf("replay resolved to seq %d id %q, want the first attempt's seq %d id %q",
			again.Sequence, again.ID, first.Sequence, first.ID)
	}
}

func TestCallerSuppliedEventIDsKeepTheRetainedLookup(t *testing.T) {
	log := openIngressLookupLog(t)
	ctx := t.Context()

	// A deterministic ID, as derived from a request, an idempotency key or a
	// certificate, is never fresh, however often it is appended.
	for round := range 3 {
		before := log.lookups()
		got, err := log.Append(ctx, Event{ID: "deterministic-id-1", Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)})
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if log.lookups()-before == 0 {
			t.Fatalf("round %d: a caller-supplied ID skipped the retained lookup", round)
		}
		if got.ID != "deterministic-id-1" {
			t.Fatalf("round %d: id %q", round, got.ID)
		}
	}
	if log.found[0] || !log.found[1] || !log.found[2] {
		t.Fatalf("lookup answers %v; the second and third appends must find the first", log.found)
	}

	// A mint token is bound to its ID: it does not bless another ID, and a
	// context minted for one ID does not make a deterministic ID fresh.
	mintCtx, minted := MintEventID(ctx)
	before := log.lookups()
	if _, err := log.Append(mintCtx, Event{ID: "deterministic-id-2", Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if log.lookups()-before == 0 {
		t.Fatal("a token minted for another ID made a caller-supplied ID fresh")
	}
	// The unrelated append did not consume the token.
	before = log.lookups()
	if _, err := log.Append(mintCtx, Event{ID: minted, Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if got := log.lookups() - before; got != 0 {
		t.Fatalf("the unconsumed token's own append made %d lookups; want 0", got)
	}
}

func TestFreshEventIDIsNotTrustedOnAdmissionRetry(t *testing.T) {
	log := openIngressLookupLog(t)
	log.failures = 1 // the first admission attempt loses its stream-position fence
	mintCtx, id := MintEventID(t.Context())
	before := log.lookups()
	if _, err := log.Append(mintCtx, Event{ID: id, Type: "test.fresh", TenantID: "tenant-fresh", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if len(log.found) != 2 {
		t.Fatalf("admission ran %d times, want 2", len(log.found))
	}
	if got := log.lookups() - before; got != 1 {
		t.Fatalf("lookups across a first fresh attempt and its retry = %d; want exactly the retry's 1", got)
	}
}

func TestMintTokenCannotBeForgedFromOutside(t *testing.T) {
	// The token type and its context key are unexported, and an ID alone
	// carries nothing: a context without a mint for the ID is never fresh.
	if claimMintedEventID(t.Context(), "anything") {
		t.Fatal("a bare context claimed a mint")
	}
	ctx, id := MintEventID(t.Context())
	if claimMintedEventID(ctx, id+"x") {
		t.Fatal("a different ID claimed the mint")
	}
	if !claimMintedEventID(ctx, id) {
		t.Fatal("the minted ID could not claim its own mint")
	}
	if claimMintedEventID(ctx, id) {
		t.Fatal("a mint was claimed twice")
	}
	// Chained mints each keep their own claim.
	ctx2, id2 := MintEventID(ctx)
	if !claimMintedEventID(ctx2, id2) || claimMintedEventID(ctx2, id) {
		t.Fatal("chained mint claims are wrong")
	}
}
