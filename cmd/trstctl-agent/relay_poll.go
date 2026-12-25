// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// minRelayPoll keeps an agent that holds very short certificates from asking for work
// in a tight loop.
const minRelayPoll = 2 * time.Second

// lastSignedLife is the remaining validity of the certificate that the control plane
// signed most recently for a key of this host, in nanoseconds; zero before the first.
var lastSignedLife atomic.Int64

// noteSignedLifetime remembers how long the certificate that was just signed lasts.
func noteSignedLifetime(certPEM []byte, now time.Time) {
	info, err := certinfo.Inspect(certPEM)
	if err != nil {
		return
	}
	lastSignedLife.Store(int64(info.NotAfter.Sub(now)))
}

// relayPollDelay is how long the agent waits before it asks for work again. A renewal
// starts a third of the certificate's life before its end, and waiting one full poll for
// the job of a certificate that lives six minutes took a large part of the time left. So
// the wait is one seventy-second of the last life that was signed here, and never longer
// than the configured one: certificates of half an hour or more keep the usual cadence
// and cost no further requests.
func relayPollDelay(configured time.Duration, life time.Duration) time.Duration {
	if life <= 0 {
		return configured
	}
	return min(configured, max(life/72, minRelayPoll))
}
