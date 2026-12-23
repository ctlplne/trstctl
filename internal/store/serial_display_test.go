// SPDX-License-Identifier: BUSL-1.1

package store

import "testing"

func TestDisplaySerialKeepsWholeBytes(t *testing.T) {
	for in, want := range map[string]string{
		"cd4f43":     "cd4f43",
		"cd4f4":      "0cd4f4",
		"CD4F4":      "0cd4f4",
		"":           "",
		"not-a-hex1": "not-a-hex1",
		"1":          "01",
	} {
		if got := DisplaySerial(in); got != want {
			t.Errorf("DisplaySerial(%q) = %q, want %q", in, got, want)
		}
	}
}
