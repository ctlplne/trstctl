// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"
)

// TestC0448TokenCreateRefusesReservedSubject: the host command never mints a
// token whose subject sits in the control plane's system-actor namespace.
func TestC0448TokenCreateRefusesReservedSubject(t *testing.T) {
	_, err := RunTokenCreate(context.Background(), nil, TokenCreateOptions{
		TenantID: "00000000-0000-0000-0000-000000000001", Subject: "trstctl:local-token-create",
	})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("err = %v, want a reserved-subject refusal", err)
	}
}
