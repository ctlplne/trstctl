// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import "testing"

// C0393: NewClient refuses cleartext http:// to a non-loopback host unless the
// caller opts in.
func TestNewClientRefusesCleartextNonLoopbackC0393(t *testing.T) {
	t.Setenv("TRSTCTL_ALLOW_INSECURE_HTTP", "")
	if _, err := NewClient(ClientConfig{Endpoint: "http://control.example.com", Token: "tok"}); err == nil {
		t.Fatal("cleartext non-loopback URL accepted")
	}
	if _, err := NewClient(ClientConfig{Endpoint: "http://control.example.com", Token: "tok", AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("opt-in refused: %v", err)
	}
	if _, err := NewClient(ClientConfig{Endpoint: "http://127.0.0.1:8443", Token: "tok"}); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
}
