// SPDX-License-Identifier: BUSL-1.1

package transport

// HeartbeatJitterFloorPercent is the shortest wait between two heartbeats, as a
// percentage of the control plane's next-heartbeat hint. An agent waits a
// uniform pick between this floor and the full hint, so a fleet never
// synchronizes on the same second. The control plane's per-agent heartbeat
// budget sustains this cadence: an agent that keeps it is never throttled.
const HeartbeatJitterFloorPercent = 80
