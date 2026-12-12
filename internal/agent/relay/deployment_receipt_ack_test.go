// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
)

// The control plane commits the receipt, retires the attempt and only
// then sends its reply. A concurrent lease extension sees a retired job.
type retiringDeployment struct {
	fakeChannel
	lease        retiringRenewalChannel
	acknowledged bool
}

func (c *retiringDeployment) ExtendJobClaim(ctx context.Context, id int64, attempt int) (time.Time, error) {
	return c.lease.ExtendJobClaim(ctx, id, attempt)
}

func (c *retiringDeployment) ReportJobResult(ctx context.Context, id int64, attempt int, outcome, detail, evidence string) (bool, error) {
	accepted, err := c.fakeChannel.ReportJobResult(ctx, id, attempt, outcome, detail, evidence)
	if err != nil || !accepted {
		return accepted, err
	}
	close(c.lease.committed)
	select {
	case <-c.lease.refused:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	select {
	case <-time.After(c.lease.replyDelay):
		c.acknowledged = true
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func TestDeploymentAcknowledgementAfterTheJobRetires(t *testing.T) {
	prepareHostRenewalConnector(t)
	for _, tc := range []struct {
		name                    string
		delay                   time.Duration
		cancelParent, wantReply bool
	}{
		{"receipt accepted before extension refusal", 30 * time.Millisecond, false, true},
		{"late acknowledgement", 3 * time.Second, false, false},
		{"caller cancel", 3 * time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			c := &retiringDeployment{lease: retiringRenewalChannel{committed: make(chan struct{}), refused: make(chan struct{}), replyDelay: tc.delay}}
			if tc.cancelParent {
				c.lease.cancelOnRefusal = cancel
			}
			cert, key, fp := hostTestCredential(t)
			c.material = map[string][]byte{"credential.cert_pem": cert, "credential.key_pem": key}
			c.jobs = []relay.Job{intentJob(t, 91, relay.DeployIntent{Connector: "envoy", Target: "edge", Fingerprint: fp,
				TargetConfig: mustJSON(t, map[string]string{"endpoint": "http://127.0.0.1:9901", "secret_name": "edge-cert"})})}
			puts := 0
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				status := http.StatusNotFound
				if req.Method == http.MethodPut {
					puts++
					status = http.StatusNoContent
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			})}
			executed, err := relay.RunOnce(ctx, c, client, 1, 60)
			if err != nil || executed != 1 || puts != 1 || c.redeemed != 1 || len(c.reports) != 1 || c.reports[0].outcome != relay.OutcomeExecuted || c.acknowledged != tc.wantReply || (ctx.Err() != nil) != tc.cancelParent {
				t.Fatalf("deployment count %d, writes %d, receipts %d, acknowledged %t, error %v", executed, puts, len(c.reports), c.acknowledged, err)
			}
			select {
			case <-c.lease.refused:
			default:
				t.Fatal("no concurrent extension")
			}
		})
	}
}
