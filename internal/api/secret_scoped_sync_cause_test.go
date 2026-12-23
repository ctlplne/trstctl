// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/secretsync"
)

func TestScopedSyncTargetErrorNamesTheCauseWithoutTargetText(t *testing.T) {
	err := scopedSyncTargetError("the target's keys could not be listed", &net.OpError{Op: "dial", Err: errors.New("secret-token-echo")})
	text := scopedSyncCauseText(err)
	if !strings.Contains(text, "could not be reached") {
		t.Fatalf("cause text = %q", text)
	}
	if strings.Contains(err.Error(), "secret-token-echo") {
		t.Fatalf("the target's text leaked: %v", err)
	}
	if got := secretsync.FailureCause(errors.New("plain")); got != "" {
		t.Fatalf("an unclassified error got cause %q", got)
	}
}
