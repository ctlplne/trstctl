// SPDX-License-Identifier: BUSL-1.1

package samlsp

import "testing"

func TestSameOriginPath(t *testing.T) {
	for in, want := range map[string]string{
		"/":                    "/",
		"/app?x=1#f":           "/app?x=1#f",
		"":                     "/",
		"app":                  "/",
		"https://evil.example": "/",
		"//evil.example":       "/",
		"/\\evil.example":      "/",
		"/a\\b":                "/",
		"/a\r\nLocation: x":    "/",
		"javascript:alert(1)":  "/",
	} {
		if got := sameOriginPath(in); got != want {
			t.Errorf("sameOriginPath(%q) = %q, want %q", in, got, want)
		}
	}
}
