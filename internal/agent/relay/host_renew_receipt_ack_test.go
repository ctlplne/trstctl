// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
)

// The service retires the job before its response reaches the agent. An
// extension at this point correctly reports that this attempt has ended.
type retiringRenewalChannel struct {
	renewChannel
	committed       chan struct{}
	refused         chan struct{}
	once            sync.Once
	replyErr        error
	replyDelay      time.Duration
	cancelOnRefusal context.CancelFunc
}

func (c *retiringRenewalChannel) ExtendJobClaim(context.Context, int64, int) (time.Time, error) {
	select {
	case <-c.committed:
		c.once.Do(func() {
			close(c.refused)
			if c.cancelOnRefusal != nil {
				c.cancelOnRefusal()
			}
		})
		return time.Time{}, relay.ErrJobClaimLost
	default:
		return time.Now().Add(900 * time.Millisecond), nil
	}
}

func (c *retiringRenewalChannel) ReportJobResultWithCustody(ctx context.Context, id int64, attempt int, outcome, detail, evidence, fingerprint string, record custody.Record) (bool, error) {
	accepted, err := c.renewChannel.ReportJobResultWithCustody(ctx, id, attempt, outcome, detail, evidence, fingerprint, record)
	if err != nil || !accepted {
		return accepted, err
	}
	close(c.committed)
	select {
	case <-c.refused:
	case <-ctx.Done():
		c.replyErr = ctx.Err()
		return false, c.replyErr
	}
	select {
	case <-time.After(c.replyDelay):
		return true, nil
	case <-ctx.Done():
		c.replyErr = ctx.Err()
		return false, c.replyErr
	}
}

func TestHostRenewalReceivesAcknowledgementAfterTheJobRetires(t *testing.T) {
	prepareHostRenewalConnector(t)
	for _, tc := range []struct {
		name         string
		delay        time.Duration
		cancelParent bool
		wantReply    bool
	}{
		{"reply within confirmed lease", 30 * time.Millisecond, false, true},
		{"lease elapsed before reply", 3 * time.Second, false, false},
		{"operator cancelled while waiting", 3 * time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			c := &retiringRenewalChannel{committed: make(chan struct{}), refused: make(chan struct{}), replyDelay: tc.delay}
			c.certPEM = []byte("ISSUED-LEAF\n")
			c.jobs = []relay.Job{renewJob(t, relay.DeployIntent{Connector: "caddy", Target: "receipt-host", SubjectCommonName: "receipt.example.test",
				TargetConfig: renewTargetConfig(t, filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem"))})}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{
				{LogicalName: "caddy", LogicalArgs: []string{"reload", "--force"}, Command: exe, Args: []string{"-test.run=^$"}},
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			if tc.cancelParent {
				c.cancelOnRefusal = cancel
			}
			executed, err := relay.RunOnceWithHost(ctx, c, http.DefaultClient, profile, 1, 60)
			if err != nil || executed != 1 || len(c.reports) != 1 || c.signCalls != 1 || (c.replyErr == nil) != tc.wantReply ||
				(ctx.Err() != nil) != tc.cancelParent {
				t.Fatalf("installed=%d signing calls=%d reports=%d acknowledgement=%v run error=%v", executed, c.signCalls, len(c.reports), c.replyErr, err)
			}
			select {
			case <-c.refused:
			default:
				t.Fatal("the final report never overlapped the retired claim")
			}
		})
	}
}
