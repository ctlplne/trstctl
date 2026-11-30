// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import "testing"

func TestCTLogBaseURLsUseHTTPS(t *testing.T) {
	for _, raw := range []string{
		"http://ct.example.test/log",
		"http://10.20.0.4/log",
		"http://127.0.0.1:8080/log",
		"http://[::1]:8080/log",
	} {
		if err := ValidateLogBaseURL(raw); err == nil {
			t.Fatalf("plaintext CT URL accepted: %s", raw)
		}
	}
	if err := ValidateLogBaseURL("https://ct.example.test/log"); err != nil {
		t.Fatalf("HTTPS CT URL rejected: %v", err)
	}
}

func TestLocalCTLogHTTPFixtureIsLoopbackOnly(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080/log", "http://[::1]:8080/log"} {
		if err := ValidateLogBaseURL(raw, true); err != nil {
			t.Fatalf("local CT fixture URL rejected: %v", err)
		}
	}
	for _, raw := range []string{"http://localhost:8080/log", "http://10.20.0.4/log", "http://127.0.0.1:8080/log?cursor=1"} {
		if err := ValidateLogBaseURL(raw, true); err == nil {
			t.Fatalf("non-fixture CT URL accepted: %s", raw)
		}
	}
}
