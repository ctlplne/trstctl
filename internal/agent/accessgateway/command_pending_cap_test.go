// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/agent/relay"
)

// pendingReviewer holds every command for review until released.
type pendingReviewer struct {
	blockingReviewer
	release chan struct{}
	once    sync.Once
	polled  chan struct{}
}

func (r *pendingReviewer) ReviewGatewayAction(ctx context.Context, jobID int64, attempt int, key string, o accessrules.Observation, final bool) (accessrules.Decision, error) {
	select {
	case r.polled <- struct{}{}:
	default:
	}
	select {
	case <-r.release:
		return r.blockingReviewer.ReviewGatewayAction(ctx, jobID, attempt, key, o, final)
	default:
	}
	d, _ := r.blockingReviewer.ReviewGatewayAction(ctx, jobID, attempt, key, o, final)
	exp := d.ObservedAt.Add(30 * time.Second)
	d.Status, d.Reason, d.ReviewExpiresAt, d.DecidedAt = accessrules.StatusPending, "review_required", &exp, d.ObservedAt
	return d, nil
}

// C0236: commands held for review wait without a shared call slot, and one
// session may hold only commandSessionPending of them, so a session parked on
// its reviewers cannot make another session's commands fail with "busy".
func TestC0236HeldReviewsDoNotStarveOtherSessionsOnTheSameTarget(t *testing.T) {
	previous := commandReviewPoll
	commandReviewPoll = 5 * time.Millisecond
	t.Cleanup(func() { commandReviewPoll = previous })
	policy, digest := gatewayBlockPolicy(t, "postgres", []string{"DROP"})
	gateway := &Gateway{cfg: Config{Logf: t.Logf}}
	connection := func(reviewer *pendingReviewer) *commandConnection {
		if reviewer.sessionID == "" {
			reviewer.protocol, reviewer.sessionID, reviewer.digest = "postgres", uuid.NewString(), digest
		}
		return &commandConnection{gateway: gateway, sessionID: reviewer.sessionID, target: "pg-shared", protocol: "postgres",
			connectionID: uuid.NewString(), policyDigest: digest, job: relay.Job{JobID: 77, Attempt: 1},
			policy: policy, reviewer: reviewer, expiresAt: time.Now().Add(time.Minute)}
	}
	attacker := &pendingReviewer{release: make(chan struct{}), polled: make(chan struct{}, 64)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	// One session, many connections, each parking a held command.
	results := make(chan error, 8)
	for range 8 {
		c := connection(attacker)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.evaluate(ctx, "query", []string{"DROP"}, []byte("DROP TABLE t"), "")
			results <- err
		}()
	}
	// Six of the eight are refused at once; two are held.
	for range 6 {
		if err := <-results; !errors.Is(err, errCommandBusy) {
			t.Fatalf("a session over its held-command cap: err=%v, want errCommandBusy", err)
		}
	}
	<-attacker.polled
	victim := &pendingReviewer{release: make(chan struct{}), polled: make(chan struct{}, 64)}
	close(victim.release)
	check, err := connection(victim).evaluate(t.Context(), "query", []string{"DROP"}, []byte("DROP TABLE t"), "")
	if err != nil || !check.durable || check.decision.Status != accessrules.StatusBlocked {
		t.Fatalf("another session on the same target: decision=%+v err=%v", check.decision, err)
	}
	cancel()
	for range 2 {
		<-results
	}
}
