// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/protocols/acme"
)

// C0450: an identifier that would reshape the http-01 URL is refused before
// any request is made.
func TestC0450HTTP01RefusesURLShapingIdentifiers(t *testing.T) {
	v := acme.HTTP01Validator{}
	for _, domain := range []string{"a.example/x", "a.example?q=1", "a.example#f", "user@a.example", "a.example\\x", "a b.example", "a.example%2f", ""} {
		err := v.Validate(context.Background(), acme.ChallengeHTTP01, domain, "tok", "ka")
		if err == nil || !strings.Contains(err.Error(), "not a plain host name") {
			t.Fatalf("%q: err = %v, want refusal before fetch", domain, err)
		}
	}
}
