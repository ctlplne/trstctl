// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestServedAgentHeartbeatBoundsBeforeAppend(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, nil, withIsolatedTenant)
	for _, req := range []*transport.HeartbeatRequest{
		{Version: "1.0", Status: "active", Executors: &transport.ExecutorReport{Version: "1.0", HostProfileError: strings.Repeat("x", 513)}},
		{Version: "1.0", Status: "active", Executors: &transport.ExecutorReport{Version: "1.0", HostProfileError: strings.Repeat("x", agentMaxHeartbeatEventBytes)}},
	} {
		before, err := h.log.LastSequence(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.client.Heartbeat(t.Context(), req)
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("oversized heartbeat status = %v", err)
		}
		after, err := h.log.LastSequence(t.Context())
		if err != nil || after != before {
			t.Fatalf("invalid heartbeat changed log head: before=%d after=%d err=%v", before, after, err)
		}
	}
	if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{Version: "1.0", Status: "active"}); err != nil {
		t.Fatalf("valid heartbeat after rejections: %v", err)
	}
}

func TestServedAgentHeartbeatRateLimitPreventsAppend(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, nil, withIsolatedTenant)
	for i := 0; i <= agentHeartbeatBurst; i++ {
		before, err := h.log.LastSequence(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{Version: "1.0", Status: "active"})
		if i < agentHeartbeatBurst && err != nil {
			t.Fatalf("heartbeat %d within burst: %v", i+1, err)
		}
		if i == agentHeartbeatBurst && status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("heartbeat above burst status = %v", err)
		}
		// The refusal carries the wait the agent must honor, not only text.
		if i == agentHeartbeatBurst && transport.RetryAfter(err) < time.Second {
			t.Fatalf("throttled heartbeat carried retry-after %s, want at least 1s", transport.RetryAfter(err))
		}
		after, readErr := h.log.LastSequence(t.Context())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if i == agentHeartbeatBurst && after != before {
			t.Fatalf("throttled heartbeat appended an event: before=%d after=%d", before, after)
		}
	}
}

// TestAgentHeartbeatBudgetCoversTheAgentJitterFloor keeps the server budget and
// the agent's jitter in step: at the shortest wait an agent ever picks, the
// bucket refills more than one beat, and it never grants more than one and a
// half beats per hinted interval.
func TestAgentHeartbeatBudgetCoversTheAgentJitterFloor(t *testing.T) {
	for _, hint := range []time.Duration{250 * time.Millisecond, 15 * time.Second, 30 * time.Second, 10 * time.Minute} {
		rate := agentHeartbeatRefillPerSecond(hint)
		floorWait := hint * transport.HeartbeatJitterFloorPercent / 100
		if got := floorWait.Seconds() * rate; got < 1.05 {
			t.Errorf("hint %s: refill over the jitter floor = %.3f beats, want at least 1.05", hint, got)
		}
		if got := hint.Seconds() * rate; got > 1.5 {
			t.Errorf("hint %s: refill over one hinted interval = %.3f beats, want at most 1.5", hint, got)
		}
	}
}

// TestServedAgentHeartbeatBudgetSustainsTheJitteredCadence waits, between
// beats, the shortest delay an agent ever picks and requires five bursts' worth
// of beats to be accepted. An agent beating at half the hint is still refused
// once its burst is spent, with a retry hint and no event appended.
func TestServedAgentHeartbeatBudgetSustainsTheJitteredCadence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		waitPercent int64
		wantRefused bool
	}{
		{name: "at the jitter floor", waitPercent: transport.HeartbeatJitterFloorPercent},
		{name: "at half the hint", waitPercent: 50, wantRefused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, nil, withIsolatedTenant)
			// The durable bucket measures elapsed time with the database clock;
			// moving its last take back stands in for the agent's wait.
			wait := func(d time.Duration) {
				t.Helper()
				if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
					tag, err := tx.Exec(t.Context(), `UPDATE rate_limits
						SET updated_at = updated_at - make_interval(secs => $2)
						WHERE tenant_id = $1 AND bucket LIKE 'agent:heartbeat:%'`, h.tenant, d.Seconds())
					if err == nil && tag.RowsAffected() != 1 {
						err = fmt.Errorf("heartbeat buckets moved = %d, want 1", tag.RowsAffected())
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			var hint time.Duration
			for beat := 1; beat <= 5*agentHeartbeatBurst; beat++ {
				before, err := h.log.LastSequence(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				resp, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{Version: "1.0", Status: "active"})
				if status.Code(err) == codes.ResourceExhausted {
					if !tc.wantRefused {
						t.Fatalf("beat %d at %d%% of the %s hint was throttled: %v", beat, tc.waitPercent, hint, err)
					}
					if !strings.Contains(status.Convert(err).Message(), "retry after") {
						t.Fatalf("throttled heartbeat has no retry hint: %v", err)
					}
					after, readErr := h.log.LastSequence(t.Context())
					if readErr != nil || after != before {
						t.Fatalf("throttled heartbeat changed the log head: before=%d after=%d err=%v", before, after, readErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("beat %d: %v", beat, err)
				}
				hint = time.Duration(resp.NextHeartbeatSeconds) * time.Second
				if hint <= 0 {
					t.Fatalf("beat %d: next heartbeat hint = %s", beat, hint)
				}
				wait(hint * time.Duration(tc.waitPercent) / 100)
			}
			if tc.wantRefused {
				t.Fatalf("an agent beating at %d%% of the hint was never throttled in %d beats", tc.waitPercent, 5*agentHeartbeatBurst)
			}
		})
	}
}
