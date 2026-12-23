// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"strings"
	"testing"
)

func TestHeartbeatFailureNamesTheTrustBundleCommand(t *testing.T) {
	err := errors.New(`rpc error: code = Unavailable desc = connection error: tls: failed to verify certificate: x509: certificate signed by unknown authority`)
	if got := heartbeatFailureText(err); !strings.Contains(got, err.Error()) || !strings.Contains(got, "trstctl agent-trust-bundle") {
		t.Fatalf("heartbeat failure = %q; want the error and the command", got)
	}
	other := errors.New("connection refused")
	if got := heartbeatFailureText(other); got != "connection refused" {
		t.Fatalf("heartbeat failure = %q; want it unchanged", got)
	}
}
