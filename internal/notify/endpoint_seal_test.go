// SPDX-License-Identifier: BUSL-1.1

package notify

import "testing"

func TestRedactEndpointKeepsOnlySchemeAndHostC0294(t *testing.T) {
	for in, want := range map[string]string{ // #nosec G101 -- fabricated URL fixtures, none is a real credential (CWE-798)
		"https://hooks.slack.com/services/T000/B000/XXXX": "https://hooks.slack.com/…",
		"https://example.test/hook?token=abc#frag":        "https://example.test/…",
		"https://example.test":                            "https://example.test",
		"https://example.test/":                           "https://example.test",
		"https://hooks.slack.com/…":                       "https://hooks.slack.com/…",
		"https://user:pw@example.test/":                   "https://example.test/…",
		"not a url":                                       "[redacted]",
		"":                                                "",
	} {
		if got := RedactEndpoint(in); got != want {
			t.Errorf("RedactEndpoint(%q) = %q, want %q", in, got, want)
		}
		if again := RedactEndpoint(RedactEndpoint(in)); again != RedactEndpoint(in) {
			t.Errorf("RedactEndpoint is not idempotent for %q: %q", in, again)
		}
	}
}
