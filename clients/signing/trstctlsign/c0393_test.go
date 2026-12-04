// SPDX-License-Identifier: MPL-2.0

package trstctlsign

import "testing"

// C0393: NewClient refuses cleartext http:// to a non-loopback host.
func TestNewClientRefusesCleartextNonLoopbackC0393(t *testing.T) {
	t.Setenv("TRSTCTL_ALLOW_INSECURE_HTTP", "")
	if _, err := NewClient("http://control.example.com", "tok", ""); err == nil {
		t.Fatal("cleartext non-loopback URL accepted")
	}
	if _, err := NewClient("http://127.0.0.1:8443", "tok", ""); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	if _, err := NewClient("https://control.example.com", "tok", ""); err != nil {
		t.Fatalf("https refused: %v", err)
	}
}
