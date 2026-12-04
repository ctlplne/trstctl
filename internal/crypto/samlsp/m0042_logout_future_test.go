// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"testing"
	"time"
)

// M0042: a logout request dated in the future is refused, so its replay
// window cannot be stretched past MaxIssueDelay.
func TestM0042FutureDatedLogoutRequestIsRefused(t *testing.T) {
	idp := newSLOIdP(t, true)
	sp, err := NewServiceProvider(sloConfig(idp.metadata))
	if err != nil {
		t.Fatal(err)
	}
	future := signedLogoutRequest(t, idp, "https://app.example.test/auth/saml/slo", idp.entityID, "alice@example.test", time.Now().UTC().Add(time.Hour))
	if _, err := sp.VerifyLogoutRequest(postLogout(t, "SAMLRequest", future)); err == nil {
		t.Fatal("a future-dated logout request was accepted")
	}
}
