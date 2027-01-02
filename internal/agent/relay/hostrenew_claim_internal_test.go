// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type leaseAnswers struct{ answers []error }

func (l *leaseAnswers) ExtendJobClaim(context.Context, int64, int) (time.Time, error) {
	err := error(nil)
	if len(l.answers) > 0 {
		err, l.answers = l.answers[0], l.answers[1:]
	}
	return time.Now().Add(time.Minute), err
}

// A claim comes with a lease. A control plane that is too busy to confirm it at once has not
// taken it back, so the job starts and is confirmed meanwhile. It used to fail there, and a
// host renewal then lost its job although nothing had gone wrong.
func TestAJobStartsUnderItsOwnLeaseWhenTheControlPlaneIsSlow(t *testing.T) {
	for name, tc := range map[string]struct {
		first  error
		lease  time.Duration
		starts bool
	}{
		"confirmed":            {nil, 0, true},
		"slow, lease ahead":    {status.Error(codes.DeadlineExceeded, "slow"), time.Minute, true},
		"slow, lease over":     {status.Error(codes.DeadlineExceeded, "slow"), -time.Second, false},
		"busy, lease ahead":    {status.Error(codes.Unavailable, "agent claim admission is busy"), time.Minute, true},
		"busy, lease over":     {status.Error(codes.Unavailable, "agent claim admission is busy"), -time.Second, false},
		"claim no longer held": {ErrJobClaimLost, time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			claim, err := maintainHostRenewClaim(t.Context(), &leaseAnswers{answers: []error{tc.first}},
				Job{JobID: 7, Attempt: 1, LeaseDeadline: time.Now().Add(tc.lease)})
			if (err == nil) != tc.starts {
				t.Fatalf("started=%t (%v), want %t", err == nil, err, tc.starts)
			}
			if claim != nil {
				if claim.ctx.Err() != nil {
					t.Fatal("the job started with its claim already given up")
				}
				claim.stop()
			}
		})
	}
}
