// SPDX-License-Identifier: BUSL-1.1

package auth_test

import (
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// TestC0448OIDCRefusesReservedSubject: an id_token whose sub starts with the
// control plane's system-actor prefix is refused at ingress.
func TestC0448OIDCRefusesReservedSubject(t *testing.T) {
	sk, err := jose.GenerateRSASigningKey("idp-1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	v := auth.OIDCVerifier{
		Issuer: testIssuer, ClientID: testClientID, Keys: sk.JWKS(),
		Now: func() time.Time { return now },
	}
	for sub, wantErr := range map[string]bool{"trstctl:local-token-create": true, " trstctl:x": true, "alice": false} {
		raw := idToken(t, sk, map[string]any{
			"iss": testIssuer, "aud": testClientID, "sub": sub, "nonce": "n",
			"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
		})
		_, err := v.Verify(raw, "n")
		if wantErr && !errors.Is(err, auth.ErrReservedSubject) {
			t.Errorf("sub %q: err = %v, want ErrReservedSubject", sub, err)
		}
		if !wantErr && err != nil {
			t.Errorf("sub %q: unexpected error %v", sub, err)
		}
	}
}
