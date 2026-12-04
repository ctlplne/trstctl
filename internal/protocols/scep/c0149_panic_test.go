// SPDX-License-Identifier: BUSL-1.1

package scep

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
)

// C0149: a panicking pooled task must release the waiter with an error.
func TestC0149RunBoundedSurvivesPanickingTask(t *testing.T) {
	pool := bulkhead.New(bulkhead.Config{Name: "c0149", Workers: 1, Queue: 1})
	defer pool.Close()
	s := &Server{pool: pool}
	errc := make(chan error, 1)
	go func() {
		_, err := s.runBounded(context.Background(), func(context.Context) ([]byte, error) { panic("boom") })
		errc <- err
	}()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("panicking task returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runBounded blocked after a task panic")
	}
}

// C0149: a caller whose context ends stops waiting for a stuck task.
func TestC0149RunBoundedStopsWaitingWhenContextEnds(t *testing.T) {
	pool := bulkhead.New(bulkhead.Config{Name: "c0149ctx", Workers: 1, Queue: 1})
	release := make(chan struct{})
	defer pool.Close()
	defer close(release)
	s := &Server{pool: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := s.runBounded(ctx, func(context.Context) ([]byte, error) { <-release; return nil, nil })
		errc <- err
	}()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected context error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runBounded ignored context end")
	}
}

// C0403: the SCEP issuance key binds the CSR, not just the client-chosen
// transaction ID.
func TestC0403SCEPKeyBindsCSR(t *testing.T) {
	a := scepIdempotencyKey(&crypto.SCEPRequest{TransactionID: "t", CSRDER: []byte("a")})
	a2 := scepIdempotencyKey(&crypto.SCEPRequest{TransactionID: "t", CSRDER: []byte("a")})
	b := scepIdempotencyKey(&crypto.SCEPRequest{TransactionID: "t", CSRDER: []byte("b")})
	if a != a2 || a == b {
		t.Fatalf("keys: retry %q vs %q, other CSR %q", a, a2, b)
	}
}
