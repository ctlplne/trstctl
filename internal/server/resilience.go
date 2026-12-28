// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
)

// requestHistoryOperationWaitLimit is how long a served request waits for a
// running event-history rewrite before it answers 503 with Retry-After.
const requestHistoryOperationWaitLimit = 15 * time.Second

// bulkheadHandler runs next on the named subsystem's bounded worker pool (AN-7 in
// the live path). When the pool is saturated it sheds fast — 503 with a
// Retry-After for a transient full queue — so a flood on one subsystem can never
// exhaust the capacity another (liveness, readiness, metrics, the signer) depends
// on. The pools are isolated, so saturating the API never starves them.
func bulkheadHandler(set *bulkhead.Set, subsystem string, next http.Handler) http.Handler {
	return bulkheadHandlerRetryAfter(set, subsystem, "1", next)
}

// bulkheadHandlerRetryAfter is bulkheadHandler for a pool whose places free up
// slowly, which asks the caller to wait longer.
func bulkheadHandlerRetryAfter(set *bulkhead.Set, subsystem, retryAfter string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done := make(chan struct{})
		returned := false
		// A request never waits out another tenant's history rewrite on its
		// worker: past this limit it answers 503 and is retried (C0140).
		r = r.WithContext(store.WithHistoryOperationWaitLimit(r.Context(), requestHistoryOperationWaitLimit))
		err := set.Submit(subsystem, func() {
			defer close(done)
			next.ServeHTTP(w, r)
			returned = true
		})
		if err != nil {
			var rej *bulkhead.Rejected
			if errors.As(err, &rej) && rej.Retryable() {
				w.Header().Set("Retry-After", retryAfter)
			}
			_ = problem.New(http.StatusServiceUnavailable, "server overloaded: the "+subsystem+" subsystem is saturated").Write(w)
			return
		}
		<-done
		if !returned {
			// The pool recovered a handler panic. Without this the
			// connection would answer an implicit empty 200 (C0478).
			_ = problem.New(http.StatusInternalServerError, "internal error").Write(w)
		}
	})
}

// clientConcurrencyLimit keeps one peer from holding every worker while it
// dribbles a POST body. The trusted-proxy middleware resolves the client before
// this wrapper runs; an untrusted X-Forwarded-For cannot choose a new bucket.
type clientConcurrencyLimit struct {
	mu        sync.Mutex
	active    map[string]int
	perClient int
}

func newClientConcurrencyLimit(perClient int) *clientConcurrencyLimit {
	if perClient < 1 {
		perClient = 1
	}
	return &clientConcurrencyLimit{active: make(map[string]int), perClient: perClient}
}

func (l *clientConcurrencyLimit) wrap(next http.Handler) http.Handler {
	limited := l.wrapEvery(next, "1")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			limited.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// wrapEvery limits every request, for a route where a read holds a place as
// long as its reader likes.
func (l *clientConcurrencyLimit) wrapEvery(next http.Handler, retryAfter string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := netsec.ClientLimiterKey(r)
		l.mu.Lock()
		if l.active[client] >= l.perClient {
			l.mu.Unlock()
			w.Header().Set("Retry-After", retryAfter)
			_ = problem.New(http.StatusTooManyRequests, "too many in-flight requests from this client").Write(w)
			return
		}
		l.active[client]++
		l.mu.Unlock()
		defer func() {
			l.mu.Lock()
			l.active[client]--
			if l.active[client] == 0 {
				delete(l.active, client)
			}
			l.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func clientLimitForPool(set *bulkhead.Set, subsystem string) *clientConcurrencyLimit {
	if pool := set.Pool(subsystem); pool != nil {
		return newClientConcurrencyLimit(max(1, pool.Stats().Workers/2))
	}
	return newClientConcurrencyLimit(1)
}
