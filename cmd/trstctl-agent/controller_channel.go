// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto/wallclock"
)

// controllerChannel is the Kubernetes controller's connection to the control plane. The
// controller runs for months and its certificate lasts a day, so it reports in as every
// agent does, renews the certificate, and connects again with the new one.
type controllerChannel struct {
	agent  *agent.Agent
	server string
	client atomic.Pointer[transport.AgentClient]
	conn   *grpc.ClientConn
	clock  wallclock.Clock
}

// controllerRenewalAttempts bounds one round of renewal attempts; between rounds the
// controller reports in.
const controllerRenewalAttempts = time.Minute

// connect opens a connection with the agent's current certificate. A call that is under
// way finishes on the connection it has.
func (c *controllerChannel) connect() error {
	creds, err := c.agent.Credentials()
	if err != nil {
		return fmt.Errorf("build Kubernetes controller channel credentials: %w", err)
	}
	conn, err := transport.Dial(c.server, creds)
	if err != nil {
		return fmt.Errorf("connect Kubernetes controller channel: %w", err)
	}
	c.client.Store(transport.NewAgentClient(conn, transport.WithAgentVersion(buildinfo.Version())))
	if previous := c.conn; previous != nil {
		time.AfterFunc(time.Minute, func() { _ = previous.Close() })
	}
	c.conn = conn
	return nil
}

// keep sends heartbeats and renews the certificate until ctx ends or stop is called.
func (c *controllerChannel) keep(ctx context.Context, rotateEvery time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.run(ctx, rotateEvery)
	}()
	return func() {
		cancel()
		<-done
		_ = c.conn.Close()
	}
}

func (c *controllerChannel) run(ctx context.Context, rotateEvery time.Duration) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano())) // #nosec G404 -- reconnect jitter, not a security decision (CWE-338)
	heartbeat := time.NewTimer(0)
	defer heartbeat.Stop()
	renewal := c.clock.NewTimer(nextRotationDelay(rotateEvery, c.agent.CertificateNotAfter(), time.Now(), rng))
	defer renewal.Stop()
	failures, reported := 0, false
	for {
		attempts := controllerRenewalAttempts
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			resp, err := c.agent.Heartbeat(ctx, channelAdapter{c: c.client.Load()}, nil)
			if err != nil {
				wait := rotateBackoff(failures, rng)
				if failures == 0 && ctx.Err() == nil {
					fmt.Fprintln(os.Stderr, "trstctl-agent: heartbeat failed:", heartbeatFailureText(err)+"; "+waitingForControlPlane(wait))
				}
				resetTimer(heartbeat, wait)
				failures++
				continue
			}
			if !reported || failures > 0 {
				fmt.Printf("trstctl-agent: heartbeat ok (tenant %s, next in %ds)\n", resp.TenantID, resp.NextHeartbeatSeconds)
			}
			failures, reported = 0, true
			resetTimer(heartbeat, heartbeatDelaySeconds(resp.NextHeartbeatSeconds, defaultHeartbeatInterval, rng))
			if !resp.RenewCertificate {
				continue
			}
			attempts = 0 // while the control plane wants a renewal, each heartbeat says so
		case <-renewal.C:
			if !renewal.Due() {
				continue
			}
		}
		if renewWithBackoff(ctx, c.agent, channelAdapter{c: c.client.Load()}, attempts, rng) {
			if err := c.connect(); err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent:", err)
			}
		}
		renewal.Reset(nextRotationDelay(rotateEvery, c.agent.CertificateNotAfter(), time.Now(), rng))
	}
}
