// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"sync/atomic"

	"github.com/google/uuid"
)

// Fresh event IDs and the duplicate lookups they make pointless.
//
// Every append used to look its event ID up in the retained history before
// publishing, to find a retained event with the same ID (duplicate
// suppression and the conflicting-identity check, C0063). For an ID that this
// very call drew from fresh randomness the lookup cannot find anything, so it
// is skipped. The difficulty is provenance: by the time an ID reaches the log
// a caller-supplied, deterministic or replayed ID looks exactly like a fresh
// one. Provenance therefore never travels as a flag the caller sets. It is
// carried by two things only this package can create:
//
//   - an ID the log mints itself inside append (the caller left it empty), and
//   - a mint token: MintEventID and MintUUIDEventID draw the ID and return a
//     context holding an unexported single-use token bound to that exact ID.
//
// The token is claimed by the first append call that carries its ID, whatever
// the outcome, so a retry of the same closure with the same ID and context, a
// second append of that ID, or an append of any other ID does the lookup. An
// admission retry after a refused stream-position fence is never fresh. The
// JetStream duplicate window on the message ID still applies to a fresh append,
// and the post-publish duplicate branch still runs its canonical comparison.

type mintedEventIDKey struct{}

// mintedEventID is one mint token. It is created only by mintEventID.
type mintedEventID struct {
	id      string
	claimed atomic.Bool
	parent  *mintedEventID
}

// MintEventID draws a fresh event ID and returns a context whose next Append
// of exactly that ID may skip the retained-ID lookup. Pass the returned
// context to the Append. The mint is single use and bound to the ID.
func MintEventID(ctx context.Context) (context.Context, string) {
	return mintEventID(ctx, NewID())
}

// MintUUIDEventID is MintEventID for callers whose event IDs are UUIDs.
func MintUUIDEventID(ctx context.Context) (context.Context, string) {
	return mintEventID(ctx, uuid.NewString())
}

func mintEventID(ctx context.Context, id string) (context.Context, string) {
	parent, _ := ctx.Value(mintedEventIDKey{}).(*mintedEventID)
	return context.WithValue(ctx, mintedEventIDKey{}, &mintedEventID{id: id, parent: parent}), id
}

// claimMintedEventID consumes the token for id, if the context carries an
// unclaimed one. It reports whether this call owns a fresh ID.
func claimMintedEventID(ctx context.Context, id string) bool {
	for token, _ := ctx.Value(mintedEventIDKey{}).(*mintedEventID); token != nil; token = token.parent {
		if token.id == id {
			return token.claimed.CompareAndSwap(false, true)
		}
	}
	return false
}

// freshEventID is one admission attempt's provenance for its event ID. Each
// lookup site claims its own use once.
type freshEventID struct {
	id         string
	ingress    atomic.Bool
	protection atomic.Bool
}

type freshLookupSite int

const (
	freshIngressLookup freshLookupSite = iota
	freshProtectionLookup
)

func (f *freshEventID) claim(site freshLookupSite, id string) bool {
	if f == nil || f.id == "" || f.id != id {
		return false
	}
	switch site {
	case freshIngressLookup:
		return f.ingress.CompareAndSwap(false, true)
	case freshProtectionLookup:
		return f.protection.CompareAndSwap(false, true)
	}
	return false
}

// freshForProtection reports whether the append whose admission scope ctx
// carries may skip its protected-publication identity lookup for id.
func freshForProtection(ctx context.Context, id string) bool {
	scope, _ := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if scope == nil {
		return false
	}
	scope.mu.Lock()
	fresh := scope.fresh
	active := scope.active
	scope.mu.Unlock()
	return active && fresh.claim(freshProtectionLookup, id)
}

// rawEventByIDUnlessFresh is the lookup protected publication makes before it
// publishes. A fresh ID cannot be retained yet.
func (l *Log) rawEventByIDUnlessFresh(ctx context.Context, id string) (Event, bool, error) {
	if freshForProtection(ctx, id) {
		return Event{}, false, nil
	}
	return l.rawEventByID(ctx, id)
}
