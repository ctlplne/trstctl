// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0448EphemeralKeyRefusesReservedSubject: a caller whose subject carries
// the reserved system-actor prefix cannot mint an API key for it.
func TestC0448EphemeralKeyRefusesReservedSubject(t *testing.T) {
	a := &API{}
	ctx := context.WithValue(context.Background(), principalCtxKey, authz.Principal{Subject: "trstctl:evil"})
	_, err := a.normalizeEphemeralAPIKeyRequest(ctx, "t", ephemeralAPIKeyJSON{Scopes: []string{"certs:read"}, TTLSeconds: 60})
	var ae *apiError
	if !errors.As(err, &ae) || ae.status != http.StatusBadRequest || !strings.Contains(ae.detail, "reserved") {
		t.Fatalf("err = %v, want a 400 reserved-subject refusal", err)
	}
}
