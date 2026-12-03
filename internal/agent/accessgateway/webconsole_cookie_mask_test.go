// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/accessweb"
)

// C0244: a console that reflects the request's Cookie header (TRACE, an echo
// page) must not hand the gateway-held session cookie to the browser in a
// header (a body can carry the console's own anti-forgery token, which is a
// held cookie value), and TRACE and CONNECT are not relayed at all.
func TestC0244HeldConsoleCookieIsMaskedAndTraceRefused(t *testing.T) {
	for method, want := range map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true, "TRACE": false, "CONNECT": false, "PROPFIND": false} {
		if webMethodAllowed(method) != want {
			t.Fatalf("webMethodAllowed(%q) = %v, want %v", method, !want, want)
		}
	}
	target, _ := url.Parse("https://console.internal/")
	c := &webConsoleClient{target: target, home: "/", in: accessweb.SignIn{Mode: accessweb.SignInForm, LoginPath: "/login"}}
	state := newWebConsoleState()
	const session = "sess-0123456789abcdef"
	state.keep(&http.Cookie{Name: "console_session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	reflected := "Cookie: console_session=" + session
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}, "X-Echo": {reflected}},
		Body: io.NopCloser(strings.NewReader(reflected + "\n")), Request: &http.Request{Method: "GET", URL: target}}
	if err := c.response(resp, state, nil); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(resp.Header.Get("X-Echo"), session) {
		t.Fatalf("the held cookie reached the browser in a header: %q", resp.Header.Get("X-Echo"))
	}
}
