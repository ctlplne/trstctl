// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certtest"
)

func TestCheckDeploymentRefusesBeforeAnythingIsSent(t *testing.T) {
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	chain, key, err := issuer.Server("app.check.test")
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := issuer.Server("other.check.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf := chain[:len(chain)-len(issuer.IntermediatePEM)]
	join := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		cert, key []byte
		ok        bool
	}{
		{"leaf and issuers in order", join(leaf, issuer.IntermediatePEM, issuer.RootPEM), key, true},
		{"leaf alone", leaf, key, true},
		{"appliance-made key", join(leaf, issuer.IntermediatePEM), nil, true},
		{"issuer first", join(issuer.IntermediatePEM, leaf), key, false},
		{"issuers swapped", join(leaf, issuer.RootPEM, issuer.IntermediatePEM), key, false},
		{"another certificate's key", join(leaf, issuer.IntermediatePEM), otherKey, false},
		{"not certificates", []byte("x"), key, false},
		{"nothing", nil, key, false},
	} {
		err := connector.CheckDeployment("f5", connector.Deployment{CertPEM: tc.cert, KeyPEM: tc.key}, time.Now())
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, connector.ErrDeploymentMaterial)) {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
