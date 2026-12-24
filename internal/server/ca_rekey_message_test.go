// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// A re-key refused for its spec names the field, and the value it needs.
func TestRekeySpecMismatchNamesTheFieldAndTheRule(t *testing.T) {
	want := api.CASpec{CommonName: "Issuing CA", MaxPathLen: 0, SignatureAlgorithm: "ecdsa-p256"}
	if field := rekeySpecMismatch(want, want); field != "" {
		t.Fatalf("equal specs differ in %q", field)
	}
	got := want
	got.SignatureAlgorithm = "rsa-2048"
	field := rekeySpecMismatch(got, want)
	if field != "signature_algorithm" || !strings.Contains(rekeySpecWant(field, want), "ecdsa-p256") {
		t.Fatalf("mismatch = %q, want = %q; want the signature algorithm and ecdsa-p256", field, rekeySpecWant(field, want))
	}
	got = want
	got.CommonName = "Other"
	if field := rekeySpecMismatch(got, want); field != "common_name" {
		t.Fatalf("mismatch = %q; want common_name", field)
	}
}
