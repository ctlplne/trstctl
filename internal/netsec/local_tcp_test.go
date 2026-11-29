// SPDX-License-Identifier: BUSL-1.1

package netsec

import "testing"

func TestCanonicalLocalTCPAddressPinsLoopback(t *testing.T) {
	for input, want := range map[string]string{
		"localhost:3101":   "127.0.0.1:3101",
		"LOCALHOST:3101":   "127.0.0.1:3101",
		" localhost :3101": "127.0.0.1:3101",
		"127.0.0.2:3101":   "127.0.0.2:3101",
		"[::1]:3101":       "[::1]:3101",
	} {
		got, err := CanonicalLocalTCPAddress(input)
		if err != nil || got != want {
			t.Fatalf("canonical local address %q = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"helper.example.test:3101", "10.0.0.8:3101", "127.0.0.1:3101/path", "127.0.0.1:0"} {
		if got, err := CanonicalLocalTCPAddress(input); err == nil {
			t.Fatalf("nonlocal or malformed address %q accepted as %q", input, got)
		}
	}
}
