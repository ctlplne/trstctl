// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/secretsync"
)

// A schedule that missed several edges runs once, on its own, and then waits
// for the next regular time of its grid. Nothing calls run-due.
func TestServedRotationSchedulerRunsMissedEdgesOnceWithoutRunDue(t *testing.T) {
	connector := newRotationCapturePusher()
	h := newServedHarness(t, config.Protocols{},
		withSecretsEnabled(t, nil),
		func(d *Deps) {
			d.SecretSyncTargets = map[string]*secretsync.Target{"ci": secretsync.NewCITarget(connector)}
		},
	)
	registerServedTenant(t, h, "served rotation scheduler loop tenant")
	op := seedScopedTokenSubject(t, h.store, h.tenant, "scheduler-op", "secrets:read", "secrets:write")
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", op,
		map[string]any{"name": "rotation/loop", "value": "loop-v1"})
	if status != http.StatusCreated {
		t.Fatalf("seed secret: status=%d body=%s", status, body)
	}
	connector.put("rotation/loop", []byte("loop-v1"))
	// Down for three and a half intervals: the edges at -3.5h, -2.5h, -1.5h
	// and -0.5h all passed.
	dueAt := time.Now().UTC().Truncate(time.Microsecond).Add(-210 * time.Minute)
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/secrets/rotation-schedules", op,
		map[string]any{
			"name": "loop", "provider": "connector:ci", "key": "rotation/loop",
			"old_ref": "version:1", "interval_seconds": 3600, "enabled": true,
			"next_run_at": dueAt.Format(time.RFC3339Nano),
		})
	if status != http.StatusCreated {
		t.Fatalf("create schedule: status=%d body=%s", status, body)
	}
	var sched secretRotationScheduleValue
	if err := json.Unmarshal(body, &sched); err != nil {
		t.Fatal(err)
	}
	if n, err := h.store.CountOverdueSecretRotationSchedules(context.Background(), time.Now().UTC(), 10*time.Minute); err != nil || n != 1 {
		t.Fatalf("overdue schedules = %d err=%v, want 1", n, err)
	}

	ran, err := h.srv.RunDueRotationSchedulesOnce(context.Background())
	if err != nil || ran != 1 {
		t.Fatalf("first scheduler pass ran %d err=%v, want 1", ran, err)
	}
	got, err := h.store.GetSecretRotationSchedule(context.Background(), h.tenant, sched.ID)
	if err != nil || got.LastRunID == nil || got.LastRunStatus == "" {
		t.Fatalf("schedule did not run on its own: %+v err=%v", got, err)
	}
	want := dueAt.Add(4 * time.Hour)
	if !got.NextRunAt.Equal(want) || !got.NextRunAt.After(time.Now()) {
		t.Fatalf("next_run_at = %s, want the next regular time %s", got.NextRunAt, want)
	}
	ran, err = h.srv.RunDueRotationSchedulesOnce(context.Background())
	if err != nil || ran != 0 {
		t.Fatalf("second pass ran %d err=%v, want 0: a missed edge must not run again", ran, err)
	}
	current, err := h.store.GetSecret(context.Background(), h.tenant, "rotation/loop")
	if err != nil || current.Version != 2 {
		t.Fatalf("secret version = %d err=%v, want exactly one rotation (2)", current.Version, err)
	}
	if n, err := h.store.CountOverdueSecretRotationSchedules(context.Background(), time.Now().UTC(), 10*time.Minute); err != nil || n != 0 {
		t.Fatalf("overdue schedules after the run = %d err=%v, want 0", n, err)
	}
}
