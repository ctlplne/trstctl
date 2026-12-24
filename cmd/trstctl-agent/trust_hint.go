// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

// heartbeatFailureText is the heartbeat error as the agent prints it. An agent that
// trusts only the HTTPS certificate of the control plane enrolls, and then every
// heartbeat fails on the agent channel's own CA, so the text says where to get it.
func heartbeatFailureText(err error) string {
	text := err.Error()
	if strings.Contains(text, "certificate is valid for") {
		text += " (the agent saved its certificate when it enrolled, so it needs no new token: start it again with --server-name set to one of the names the server's certificate covers)"
	}
	if strings.Contains(text, "unknown authority") {
		text += " (the agent does not trust the CA of the agent channel; on the control plane host, run `trstctl agent-trust-bundle > agent-trust.pem` and start the agent with --ca-bundle agent-trust.pem)"
	}
	return text
}

// checkAgentChannel proves the agent can reach the agent channel and verify the
// server's certificate before the bootstrap token is spent.
func checkAgentChannel(ctx context.Context, addr, serverName string, caPEM []byte) error {
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := mtls.ProbeServerIdentity(probeCtx, addr, serverName, caPEM)
	var mismatch *mtls.ServerNameMismatchError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &mismatch):
		return fmt.Errorf("the agent channel at %s presents a certificate for %s, not %s. The bootstrap token is not used up. Start the agent again with --server-name set to one of those names (default: the agent's --name)",
			addr, strings.Join(mismatch.Names, ", "), mismatch.Expected)
	default:
		return fmt.Errorf("the agent cannot reach or verify the agent channel at %s as %q: %v. The bootstrap token is not used up. Check --server (address), --server-name (the name in the server's certificate) and --ca-bundle (the CA that issued it)",
			addr, serverName, err)
	}
}
