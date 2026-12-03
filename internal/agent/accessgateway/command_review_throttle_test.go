// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/agent/relay"
)

// throttledReviewer refuses the first calls as the control plane's per-agent
// meter does, then decides.
type throttledReviewer struct {
	blockingReviewer
	refusals, calls int
}

func (r *throttledReviewer) ReviewGatewayAction(ctx context.Context, jobID int64, attempt int, key string, o accessrules.Observation, final bool) (accessrules.Decision, error) {
	r.calls++
	if r.calls <= r.refusals {
		return accessrules.Decision{}, status.Error(codes.ResourceExhausted, "agent request rate exceeded")
	}
	return r.blockingReviewer.ReviewGatewayAction(ctx, jobID, attempt, key, o, final)
}

// A metered read is not a decision. A command whose review call is rate
// limited stays held and is asked about again; it is neither run nor reported
// as an audit failure. A meter that never clears still ends in a refusal.
func TestHeldCommandReviewRetriesAMeteredRead(t *testing.T) {
	previous := commandReviewPoll
	commandReviewPoll = time.Millisecond
	t.Cleanup(func() { commandReviewPoll = previous })
	policy, digest := gatewayBlockPolicy(t, "postgres", []string{"DROP"})
	connection := func(reviewer *throttledReviewer) *commandConnection {
		reviewer.protocol, reviewer.sessionID, reviewer.digest = "postgres", uuid.NewString(), digest
		return &commandConnection{gateway: &Gateway{cfg: Config{Logf: t.Logf}}, sessionID: reviewer.sessionID, target: "pg-throttle",
			protocol: "postgres", connectionID: uuid.NewString(), policyDigest: digest, job: relay.Job{JobID: 51, Attempt: 1},
			policy: policy, reviewer: reviewer, expiresAt: time.Now().Add(time.Minute)}
	}

	briefly := &throttledReviewer{refusals: 3}
	check, err := connection(briefly).evaluate(t.Context(), "query", []string{"DROP"}, []byte("DROP TABLE t"), "")
	if err != nil || !check.durable || check.decision.Status != accessrules.StatusBlocked || briefly.calls != 4 {
		t.Fatalf("after three metered reads: decision=%+v durable=%t calls=%d err=%v", check.decision, check.durable, briefly.calls, err)
	}

	forever := &throttledReviewer{refusals: 1 << 30}
	check, err = connection(forever).evaluate(t.Context(), "query", []string{"DROP"}, []byte("DROP TABLE t"), "")
	if status.Code(err) != codes.ResourceExhausted || check.durable || forever.calls != commandReviewThrottleRetries+1 {
		t.Fatalf("a meter that never clears: durable=%t calls=%d err=%v, want a refusal after %d retries", check.durable, forever.calls, err, commandReviewThrottleRetries)
	}
}
