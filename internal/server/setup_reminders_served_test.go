// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

func TestServedKeyBackupRemindersReachInboxOnceOnDaysOneThreeAndSeven(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	type sweeper interface {
		RunSetupRemindersOnce(context.Context, time.Time) error
	}
	worker, ok := any(c.h.srv).(sweeper)
	if !ok {
		t.Fatal("the running control plane has no setup reminder sweep")
	}
	state, found, err := c.h.store.InstallStateFor(ctx, tenant)
	if err != nil || !found || state.ClaimedAt.IsZero() {
		t.Fatalf("missing claim time: %v", err)
	}
	admin := seedServedAPIToken(t, ctx, c.h.store, tenant, claimUser, []string{"*"})
	check := func(want int) {
		t.Helper()
		status, body := secretsReq(t, c.h, http.MethodGet, "/api/v1/notifications", admin, nil)
		if status != http.StatusOK {
			t.Fatalf("notification inbox returned %d", status)
		}
		var page struct {
			Items []struct{ Kind, Detail string }
		}
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, item := range page.Items {
			if item.Kind == "setup.key_backup_unconfirmed" {
				got++
				if !strings.Contains(item.Detail, "Back up your deployment key") {
					t.Fatalf("inbox omitted the operator's next step: %q", item.Detail)
				}
			}
		}
		if got != want {
			t.Fatalf("inbox has %d backup reminders, want %d", got, want)
		}
	}
	sweep := func(elapsed time.Duration) {
		t.Helper()
		if err := worker.RunSetupRemindersOnce(ctx, state.ClaimedAt.Add(elapsed)); err != nil {
			t.Fatal(err)
		}
	}
	sweep(24*time.Hour - time.Second)
	check(0)
	for i, day := range []int{1, 3, 7} {
		now := state.ClaimedAt.Add(time.Duration(day) * 24 * time.Hour)
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- worker.RunSetupRemindersOnce(ctx, now) }()
		}
		for range 2 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		check(i + 1)
	}
	sweep(30 * 24 * time.Hour)
	check(3)
	days := map[int]int{}
	if err := c.h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == tenant && e.Type == "setup.key_backup.reminder" {
			var fact struct{ Day int }
			if err := json.Unmarshal(e.Data, &fact); err != nil {
				return err
			}
			days[fact.Day]++
		}
		return nil
	}); err != nil || len(days) != 3 || days[1] != 1 || days[3] != 1 || days[7] != 1 {
		t.Fatalf("event days %v error %v", days, err)
	}
}

func TestServedKeyBackupConfirmationStopsLaterReminders(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	worker, ok := any(c.h.srv).(interface {
		RunSetupRemindersOnce(context.Context, time.Time) error
	})
	if !ok {
		t.Fatal("the running control plane has no setup reminder sweep")
	}
	state, found, err := c.h.store.InstallStateFor(ctx, tenant)
	if err != nil || !found {
		t.Fatalf("missing claim: %v", err)
	}
	admin := seedServedAPIToken(t, ctx, c.h.store, tenant, claimUser, []string{"*"})
	if err := worker.RunSetupRemindersOnce(ctx, state.ClaimedAt.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	status, _ := secretsReqKey(t, c.h, http.MethodPost, "/api/v1/setup/key-backup/confirm", admin, "confirm-before-day-three", map[string]bool{"confirmed": true})
	if status != http.StatusOK {
		t.Fatalf("confirmation HTTP %d", status)
	}
	if err := worker.RunSetupRemindersOnce(ctx, state.ClaimedAt.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	count := 0
	if err := c.h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == tenant && e.Type == "setup.key_backup.reminder" {
			count++
		}
		return nil
	}); err != nil || count != 1 {
		t.Fatalf("recorded %d reminders across confirmation: %v", count, err)
	}
}
