// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/accessweb"
	"trstctl.com/trstctl/internal/crypto/infratest"
)

// C0244: a console that reflects the request's Cookie header (TRACE, an echo
// page) must not hand the gateway-held session cookie to the browser in a
// header or a body, and TRACE and CONNECT are not relayed at all.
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
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(resp.Header.Get("X-Echo"), session) || strings.Contains(string(body), session) || len(body) != len(reflected)+1 {
		t.Fatalf("the held cookie reached the browser: header %q body %q", resp.Header.Get("X-Echo"), body)
	}
}

// C0244: a held cookie value never reaches the browser in a page either. A
// console that prints its anti-forgery token (a held cookie) into a form, or
// echoes the request's cookies, gives the browser a stand-in of the same
// length; the browser sends the stand-in back in a form field, a query, a
// header or a JSON body, and the console receives the real value.
func TestC0244HeldCookieInAPageIsAStandInTheGatewayPutsBack(t *testing.T) {
	const token = "tok+A/b=0123456789abcdefXYZ" // form-encodes differently
	var mu sync.Mutex
	got := map[string]string{}
	console := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/form":
			http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("X-Csrf-Token", token)
			_, _ = io.WriteString(w, `<form method="post" action="/save"><input type="hidden" name="csrf" value="`+token+`"></form>`)
		case "/echo":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "Cookie: "+r.Header.Get("Cookie")) // #nosec G705 -- a test console that echoes its request, served as text/plain (CWE-79)
		case "/save":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			got["query"], got["header"], got["type"] = r.URL.Query().Get("t"), r.Header.Get("X-Csrf-Token"), r.Header.Get("Content-Type")
			if strings.HasPrefix(got["type"], "application/json") {
				got["json"] = string(body)
			} else if form, err := url.ParseQuery(string(body)); err == nil {
				got["form"] = form.Get("csrf")
			}
			got["length"] = strconv.FormatInt(r.ContentLength, 10) + "/" + strconv.Itoa(len(body))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(console.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: console.Certificate().Raw})
	intent := SessionIntent{SessionID: "web-standin", TargetType: TargetWeb, UpstreamURL: console.URL, UpstreamCAPEM: string(caPEM),
		WebSignIn: &accessweb.SignIn{Mode: accessweb.SignInBasic}}
	state := newWebConsoleState()
	browser := newWebBrowser(t, context.Background(), intent, `{"username":"admin","password":"Console-Pass-1!x"}`, state, nil)

	status, page := browser.get(t, "/form")
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if status != http.StatusOK || m == nil {
		t.Fatalf("the form: %d %s", status, page)
	}
	standIn := m[1]
	if standIn == token || len(standIn) != len(token) || strings.Contains(standIn, "*") {
		t.Fatalf("the browser received %q in place of the held token", standIn)
	}
	if _, echoed := browser.get(t, "/echo"); !strings.Contains(echoed, "csrftoken="+standIn) {
		t.Fatalf("an echoed cookie header reached the browser as %q", echoed)
	}

	resp := browser.post(t, "/save?t="+standIn, url.Values{"csrf": {standIn}, "note": {"hello"}}, false)
	_ = resp.Body.Close()
	mu.Lock()
	if resp.StatusCode != http.StatusNoContent || got["form"] != token || got["query"] != token || !strings.HasSuffix(got["length"], "/"+strings.Split(got["length"], "/")[0]) {
		t.Fatalf("the console received form %q query %q (length %s), status %d", got["form"], got["query"], got["length"], resp.StatusCode)
	}
	mu.Unlock()

	req, _ := http.NewRequest(http.MethodPost, browser.tunnel+"/save", strings.NewReader(`{"csrf":"`+standIn+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", browser.tunnel)
	req.Header.Set("X-Csrf-Token", standIn)
	resp, err := browser.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	if got["json"] != `{"csrf":"`+token+`"}` || got["header"] != token {
		t.Fatalf("the console received JSON %q and header %q", got["json"], got["header"])
	}
	mu.Unlock()

	if seen := browser.seen(); bytes.Contains(seen, []byte(token)) || bytes.Contains(seen, []byte(url.QueryEscape(token))) {
		t.Fatal("the browser's traffic carries the held cookie value")
	}
	// Another session's stand-in for the same value differs, and an ended
	// session puts nothing back.
	other := newWebConsoleState()
	other.keep(&http.Cookie{Name: "csrftoken", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if masks := other.cookieMasks(); len(masks) == 0 || string(masks[0].put) == standIn {
		t.Fatal("two sessions share a stand-in")
	}
	state.destroy()
	if len(state.cookieMasks()) != 0 {
		t.Fatal("an ended session still maps stand-ins")
	}
}

// C0244: where the template names the console's sign-out page, ending the
// session signs out at the console, so the console's session cookie is
// worth nothing afterwards. Without one the console keeps its session.
func TestC0244EndingTheSessionSignsOutAtTheConsole(t *testing.T) {
	for _, tc := range []struct {
		name, path, method string
		left               int
	}{{"sign-out page", "/logout", "", 0}, {"sign-out page by post", "/logout", accessweb.SignOutPost, 0}, {"no sign-out page", "", "", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			console := infratest.StartWebConsole("admin", webTestPassword)
			t.Cleanup(console.Close)
			intent := SessionIntent{SessionID: "web-signout", TargetType: TargetWeb, UpstreamURL: console.URL(), UpstreamCAPEM: string(console.CAPEM()),
				WebSignIn: &accessweb.SignIn{Mode: accessweb.SignInForm, LoginPath: "/login", UsernameField: "username", PasswordField: "password",
					SignOutPath: tc.path, SignOutMethod: tc.method}}
			if err := intent.WebSignIn.Validate(); err != nil {
				t.Fatal(err)
			}
			state := newWebConsoleState()
			browser := newWebBrowser(t, context.Background(), intent, `{"username":"admin","password":"`+webTestPassword+`"}`, state, nil)
			if status, page := browser.get(t, "/"); status != http.StatusOK || !strings.Contains(page, "Signed in as admin") {
				t.Fatalf("the dashboard: %d %s", status, page)
			}
			if len(console.SessionCookies()) != 1 {
				t.Fatalf("console sessions before the end: %d", len(console.SessionCookies()))
			}
			state.destroy()
			if got := len(console.SessionCookies()); got != tc.left {
				t.Fatalf("console sessions after the end: %d, want %d", got, tc.left)
			}
			if console.SignIns() != 1 {
				t.Fatalf("the sign-out signed in again: %d sign-ins", console.SignIns())
			}
			state.destroy() // a second end does nothing
		})
	}
}
