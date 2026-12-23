// SPDX-License-Identifier: BUSL-1.1

package main

import "strings"

// heartbeatFailureText is the heartbeat error as the agent prints it. An agent that
// trusts only the HTTPS certificate of the control plane enrolls, and then every
// heartbeat fails on the agent channel's own CA, so the text says where to get it.
func heartbeatFailureText(err error) string {
	text := err.Error()
	if strings.Contains(text, "unknown authority") {
		text += " (the agent does not trust the CA of the agent channel; on the control plane host, run `trstctl agent-trust-bundle > agent-trust.pem` and start the agent with --ca-bundle agent-trust.pem)"
	}
	return text
}
