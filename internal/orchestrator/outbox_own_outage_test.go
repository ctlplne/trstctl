// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type outageRow struct {
	status    string
	attempts  int
	lastError string
}

func readOutageRow(t *testing.T, s *store.Store, id int64) outageRow {
	t.Helper()
	var row outageRow
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT status, attempts, COALESCE(last_error, '') FROM outbox WHERE tenant_id=$1 AND id=$2`,
			tenantA, id).Scan(&row.status, &row.attempts, &row.lastError)
	}); err != nil {
		t.Fatal(err)
	}
	return row
}

// The signer stopped, or the event log does. Work that ends inside this installation
// waits for it, however long it takes: the retry budget is there for a receiver that
// keeps refusing, and 10 attempts were used up after about 8 minutes, so a longer outage
// ended every certificate request and renewal that waited as failed.
func TestAnOutageOfItsOwnSystemsDoesNotEndTheWaitingWork(t *testing.T) {
	const dest = "bounded.signs"
	scope := orchestrator.DestinationScope{IncludeDestinations: []string{dest}}
	for _, tc := range []struct {
		name, class string
		outage      error
	}{
		{"signer", "signer_unavailable", fmt.Errorf("server: sign: %w", crypto.ErrSignerUnavailable)},
		{"event log", "event_log_unavailable", fmt.Errorf("server: record: %w: nats: timeout", events.ErrPublish)},
		{"restore", "event_log_unavailable", fmt.Errorf("server: record: %w", store.ErrRestoreInProgress)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			mustRegisterTenant(t, s, tenantA)
			clock := time.Now().UTC()
			ob := orchestrator.NewOutbox(s, orchestrator.WithCallBoundedDestinations(dest), orchestrator.WithNow(func() time.Time { return clock }))
			id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "waits", Payload: []byte(`{}`)})
			outcome := tc.outage
			deliver := orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return outcome })
			attempt := func() bool {
				t.Helper()
				claimed, err := ob.DispatchOneScoped(t.Context(), deliver, scope)
				if err != nil {
					t.Fatal(err)
				}
				return claimed
			}

			attempts := 0
			for began := clock; clock.Sub(began) < time.Hour; clock = clock.Add(time.Second) {
				if !attempt() {
					continue
				}
				attempts++
				row := readOutageRow(t, s, id)
				if row.status != "pending" || row.lastError != tc.class || row.attempts != attempts {
					t.Fatalf("after %s and %d attempts the work is %+v, want it pending with %s", clock.Sub(began), attempts, row, tc.class)
				}
			}
			// It asks again every few seconds, so that it goes on soon after the outage, and
			// not at every sweep.
			if attempts < 600 || attempts > 1300 {
				t.Fatalf("%d attempts in an hour, want one about every five seconds", attempts)
			}

			// The outage used up nothing: an ordinary failure still has its ten attempts.
			outcome = errors.New("the receiver refused it")
			failures := 0
			for deadline := clock.Add(2 * time.Hour); clock.Before(deadline); clock = clock.Add(time.Second) {
				if attempt() {
					failures++
				}
				if readOutageRow(t, s, id).status == "failed" {
					break
				}
			}
			if failures != 10 {
				t.Fatalf("after the outage the work ended after %d ordinary failures, want 10", failures)
			}
		})
	}
}

// The work goes on within seconds of the end of the outage.
func TestTheWaitingWorkGoesOnSoonAfterTheOutage(t *testing.T) {
	const dest = "bounded.signs"
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	clock := time.Now().UTC()
	ob := orchestrator.NewOutbox(s, orchestrator.WithCallBoundedDestinations(dest), orchestrator.WithNow(func() time.Time { return clock }))
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "waits", Payload: []byte(`{}`)})
	outcome := crypto.ErrSignerUnavailable
	sweep := func() {
		t.Helper()
		if _, err := ob.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return outcome }),
			orchestrator.DestinationScope{IncludeDestinations: []string{dest}}); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 * 60 {
		sweep()
		clock = clock.Add(time.Second)
	}
	outcome = nil
	ended := clock
	for readOutageRow(t, s, id).status != "delivered" {
		if clock.Sub(ended) > 8*time.Second {
			t.Fatalf("%s after a 20-minute outage the work still waits: %+v", clock.Sub(ended), readOutageRow(t, s, id))
		}
		clock = clock.Add(time.Second)
		sweep()
	}
}

// A command that ends inside this installation says nothing about the next one: a receiver
// that keeps failing is given a pause, which here would hold back every other renewal of the
// tenant for one that ran out of time.
func TestAFailingLocalCommandDoesNotHoldBackTheOthers(t *testing.T) {
	const local, remote = "bounded.signs", "remote.signs"
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	clock := time.Now().UTC().Add(time.Minute)
	ob := orchestrator.NewOutbox(s, orchestrator.WithCallBoundedDestinations(local), orchestrator.WithNow(func() time.Time { return clock }))
	for _, tc := range []struct {
		dest   string
		goesOn bool
	}{{local, true}, {remote, false}} {
		for i, failure := range []error{context.DeadlineExceeded, errors.New("refused"), errors.New("refused")} {
			enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: tc.dest, IdempotencyKey: fmt.Sprint(tc.dest, i), Payload: []byte(`{}`)})
			claimed, err := ob.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return failure }),
				orchestrator.DestinationScope{IncludeDestinations: []string{tc.dest}})
			if err != nil || !claimed {
				t.Fatalf("%s failure %d: claimed=%t err=%v", tc.dest, i, claimed, err)
			}
		}
		next := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: tc.dest, IdempotencyKey: tc.dest + "next", Payload: []byte(`{}`)})
		if _, err := ob.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return nil }),
			orchestrator.DestinationScope{IncludeDestinations: []string{tc.dest}}); err != nil {
			t.Fatal(err)
		}
		if row := readOutageRow(t, s, next); (row.status == "delivered") != tc.goesOn {
			t.Fatalf("%s: after three failures the next command is %+v, want delivered=%t", tc.dest, row, tc.goesOn)
		}
	}
}

// A handler that talks to a receiver may have reached it before its own system failed.
// Such a delivery keeps its budget, so an outage never repeats it without end.
func TestAnOutageDoesNotLiftTheBudgetOfARemoteDelivery(t *testing.T) {
	const dest = "remote.signs"
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	ob := zeroBackoffBox(s, orchestrator.WithCircuitBreaker(0, 0))
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "remote", Payload: []byte(`{}`)})
	for range 10 {
		if _, err := ob.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return crypto.ErrSignerUnavailable }),
			orchestrator.DestinationScope{IncludeDestinations: []string{dest}}); err != nil {
			t.Fatal(err)
		}
	}
	if row := readOutageRow(t, s, id); row.status != "failed" || row.attempts != 10 {
		t.Fatalf("a remote delivery is %+v after 10 failures, want it failed", row)
	}
}
