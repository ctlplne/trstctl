// SPDX-License-Identifier: MPL-2.0

package trstctl

import (
	"context"
	"strings"
	"testing"
)

// C0393: the SDK will not send the bearer token over cleartext http:// to a
// host that is not loopback unless the caller opts in by name.
func TestCleartextNonLoopbackBaseURLRefusedC0393(t *testing.T) {
	t.Setenv("TRSTCTL_ALLOW_INSECURE_HTTP", "")
	for _, base := range []string{"http://control.example.com", "http://10.1.2.3:8080"} {
		c := New(base, "tok")
		_, err := c.doStatus(context.Background(), "GET", "/api/v1/x", requestOptions{}, nil)
		if err == nil || !strings.Contains(err.Error(), "clear text") {
			t.Fatalf("%s: err = %v, want refusal", base, err)
		}
	}
	for _, base := range []string{"http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		if err := requireSecureBaseURL(base, false); err != nil {
			t.Fatalf("%s refused: %v", base, err)
		}
	}
	if err := requireSecureBaseURL("http://control.example.com", true); err != nil {
		t.Fatalf("explicit opt-in refused: %v", err)
	}
	t.Setenv("TRSTCTL_ALLOW_INSECURE_HTTP", "1")
	if err := requireSecureBaseURL("http://control.example.com", false); err != nil {
		t.Fatalf("env opt-in refused: %v", err)
	}
}
