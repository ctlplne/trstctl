// SPDX-License-Identifier: BUSL-1.1

package mtls

import "testing"

func TestCanonicalAgentCertificateSerial(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		invalid     bool
	}{
		{input: "0F0A", want: "f0a"},
		{input: "0x00A1", want: "a1"},
		{input: "00:F0:0A", want: "f00a"},
		{input: "  ", want: ""},
		{input: "00", invalid: true},
		{input: "0x", invalid: true},
		{input: "0xGG", invalid: true},
		{input: "12-ZZ", invalid: true},
	} {
		got, err := CanonicalAgentCertificateSerial(tc.input)
		if (err != nil) != tc.invalid || got != tc.want {
			t.Errorf("serial %q: got %q, %v; want %q, invalid=%t", tc.input, got, err, tc.want, tc.invalid)
		}
	}
}
