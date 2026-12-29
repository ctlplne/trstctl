// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestOIDCPreLoginRetainsFixedSizeUserAgentBinding(t *testing.T) {
	store := newOIDCPreLoginStore(nil, 0, oidcPreLoginLimits{})
	userAgent := strings.Repeat("browser-version/", 4096)
	id, err := store.create(t.Context(), "state", "nonce", "verifier", "198.51.100.1", userAgent, "/")
	if err != nil {
		t.Fatal(err)
	}
	entry := store.entries[string(preLoginDigest(id))]
	if len(entry.UserAgentDigest) != 32 ||
		!crypto.ConstantTimeEqual(entry.UserAgentDigest, crypto.SHA256Sum([]byte(userAgent))) {
		t.Fatal("pre-login browser binding did not retain a fixed-size digest")
	}
}
