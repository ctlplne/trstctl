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

func TestStoredSerialFindsWhatPeopleCopy(t *testing.T) {
	for in, want := range map[string]string{
		"0a1b2c": "a1b2c", "0A:1B:2C": "a1b2c", "a1b2c": "a1b2c", "00": "0", "": "",
	} {
		if got := StoredSerial(in); got != want {
			t.Errorf("StoredSerial(%q) = %q, want %q", in, got, want)
		}
	}
}
