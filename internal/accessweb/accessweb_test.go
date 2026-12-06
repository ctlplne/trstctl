// SPDX-License-Identifier: BUSL-1.1

package accessweb

import (
	"net/url"
	"testing"
)

func TestSignInValidateA273(t *testing.T) {
	good := []SignIn{
		{Mode: SignInForm, LoginPath: "/login", UsernameField: "username", PasswordField: "password"},
		{Mode: SignInForm, LoginPath: "/ui/sign-in", UsernameField: "user[name]", PasswordField: "user[password]", BrowserCookies: []string{"XSRF-TOKEN"}},
		{Mode: SignInHeader, Header: "Authorization", HeaderPrefix: "Bearer "},
		{Mode: SignInHeader, Header: "X-Api-Key"},
		{Mode: SignInBasic},
	}
	for _, s := range good {
		if err := s.Validate(); err != nil {
			t.Fatalf("%+v: %v", s, err)
		}
	}
	bad := map[string]SignIn{
		"no mode":              {},
		"unknown mode":         {Mode: "saml"},
		"form without page":    {Mode: SignInForm, UsernameField: "u", PasswordField: "p"},
		"form page with query": {Mode: SignInForm, LoginPath: "/login?next=/", UsernameField: "u", PasswordField: "p"},
		"form page relative":   {Mode: SignInForm, LoginPath: "login", UsernameField: "u", PasswordField: "p"},
		"form page escapes":    {Mode: SignInForm, LoginPath: "/a/../login", UsernameField: "u", PasswordField: "p"},
		"form page host":       {Mode: SignInForm, LoginPath: "//evil.example/login", UsernameField: "u", PasswordField: "p"},
		"form same fields":     {Mode: SignInForm, LoginPath: "/login", UsernameField: "p", PasswordField: "p"},
		"form field quote":     {Mode: SignInForm, LoginPath: "/login", UsernameField: `u"`, PasswordField: "p"},
		"form with header":     {Mode: SignInForm, LoginPath: "/login", UsernameField: "u", PasswordField: "p", Header: "X-Api-Key"},
		"header cookie":        {Mode: SignInHeader, Header: "Cookie"},
		"header host":          {Mode: SignInHeader, Header: "Host"},
		"header forwarded":     {Mode: SignInHeader, Header: "X-Forwarded-For"},
		"header bad name":      {Mode: SignInHeader, Header: "X Api"},
		"header prefix CRLF":   {Mode: SignInHeader, Header: "Authorization", HeaderPrefix: "Bearer\r\n"},
		"header with form":     {Mode: SignInHeader, Header: "X-Api-Key", LoginPath: "/login"},
		"basic with header":    {Mode: SignInBasic, Header: "X-Api-Key"},
		"cookie twice":         {Mode: SignInBasic, BrowserCookies: []string{"a", "a"}},
		"cookie bad name":      {Mode: SignInBasic, BrowserCookies: []string{"a b"}},
		"too many cookies":     {Mode: SignInBasic, BrowserCookies: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}},
	}
	for name, s := range bad {
		if s.Validate() == nil {
			t.Fatalf("%s: accepted %+v", name, s)
		}
	}
	if !(SignIn{Mode: SignInBasic, BrowserCookies: []string{"XSRF-TOKEN"}}).AllowsBrowserCookie("XSRF-TOKEN") ||
		(SignIn{Mode: SignInBasic}).AllowsBrowserCookie("session") {
		t.Fatal("browser cookie allowance")
	}
}

func TestRouteValidateA273(t *testing.T) {
	ca := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	for _, r := range []Route{
		{URL: "https://grafana.internal.example"},
		{URL: "https://10.0.0.5:8443/", CAPEM: ca, ServerName: "console.internal.example"},
		{URL: "https://apps.internal.example/console/"},
		{URL: "https://apps.internal.example/tools/console"},
	} {
		if err := r.Validate(false); err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
	}
	if err := (Route{URL: "http://127.0.0.1:8080"}).Validate(true); err != nil {
		t.Fatalf("lab loopback: %v", err)
	}
	for name, r := range map[string]Route{
		"plain http":         {URL: "http://console.internal.example"},
		"loopback, no opt":   {URL: "https://127.0.0.1:8443"},
		"user info":          {URL: (&url.URL{Scheme: "https", User: url.UserPassword("admin", "x"), Host: "console.internal.example"}).String()},
		"dot segment":        {URL: "https://console.internal.example/admin/../other"},
		"escaped path":       {URL: "https://console.internal.example/ad%2Fmin"},
		"empty segment":      {URL: "https://console.internal.example//admin"},
		"two slashes after":  {URL: "https://console.internal.example/admin//"},
		"query":              {URL: "https://console.internal.example/?a=b"},
		"fragment":           {URL: "https://console.internal.example/#x"},
		"no host":            {URL: "https:///"},
		"other scheme":       {URL: "ftp://console.internal.example"},
		"CA not PEM":         {URL: "https://console.internal.example", CAPEM: "not a certificate"},
		"server name spaces": {URL: "https://console.internal.example", ServerName: "a b"},
	} {
		if r.Validate(false) == nil {
			t.Fatalf("%s: accepted %+v", name, r)
		}
	}
	if (Route{URL: "https://console.internal.example/"}).Origin() != "https://console.internal.example" {
		t.Fatal("origin")
	}
}

// TestRoutePathA273O3: a route under a path keeps its origin apart from its
// path; a request path is under the console's path only as a whole segment,
// never through a dot segment or a backslash; a form sign-in must post under
// it, and a header or basic sign-in posts nowhere.
func TestRoutePathA273O3(t *testing.T) {
	at, under := Route{URL: "https://console.internal.example"}, Route{URL: "https://apps.internal.example/tools/console"}
	if at.Prefix() != "/" || under.Prefix() != "/tools/console/" || under.Origin() != "https://apps.internal.example" ||
		(Route{URL: "https://apps.internal.example/tools/console/"}).Prefix() != "/tools/console/" {
		t.Fatalf("prefixes: %q %q, origin %q", at.Prefix(), under.Prefix(), under.Origin())
	}
	for p, want := range map[string]bool{
		"/tools/console/": true, "/tools/console/settings": true, "/tools/console/a/b?x": true,
		"/": false, "/tools/console": false, "/tools/consoles/x": false, "/other-app": false,
		"/tools/console/../other-app": false, "/tools/console/./x": false, `/tools/console/..\other-app`: false,
	} {
		if under.Within(p) != want {
			t.Fatalf("%s within %s = %v", p, under.Prefix(), !want)
		}
	}
	if !at.Within("/anything/../at-all") {
		t.Fatal("a console at its origin takes every path")
	}
	form := SignIn{Mode: SignInForm, LoginPath: "/tools/console/login", UsernameField: "u", PasswordField: "p"}
	outside := form
	outside.LoginPath = "/login"
	if !under.SignsInWithin(form) || under.SignsInWithin(outside) || !under.SignsInWithin(SignIn{Mode: SignInBasic}) || !at.SignsInWithin(outside) {
		t.Fatal("sign-in pages under the console's path")
	}
}

func TestCR915ServletPathParametersCannotEscapeConsole(t *testing.T) {
	route := Route{URL: "https://apps.internal.example/console/"}
	for _, path := range []string{
		"/console/..;/manager", "/console/.;jsessionid=x/manager",
		"/console/..;jsessionid=x/manager", "/console/%2e%2e;/manager",
	} {
		if route.Within(path) {
			t.Errorf("servlet path %q escaped the reviewed console", path)
		}
	}
	for _, raw := range []string{
		"/console/%2e%2e;/manager", "/console/%2f..;/manager",
		"/console/%252e%252e%253b/manager", "/console/settings%2ejson",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if route.WithinURL(u) {
			t.Errorf("encoded request path %q escaped the reviewed console", raw)
		}
	}
	if u, err := url.Parse("/console/settings"); err != nil || !route.WithinURL(u) {
		t.Fatalf("ordinary request under console refused: %v", err)
	}
	for _, path := range []string{"/console/..;/manager", "/console/.;jsessionid=x/login"} {
		signIn := SignIn{Mode: SignInForm, LoginPath: path, UsernameField: "user", PasswordField: "pass"}
		if signIn.Validate() == nil {
			t.Errorf("form sign-in accepted servlet path %q", path)
		}
		if route.SignsInWithin(signIn) {
			t.Errorf("form sign-in %q escaped the reviewed console", path)
		}
	}
}

// TestSingleSignOnRouteA273O1: a single sign-on template fills the identity
// provider's form fields and starts at the console's sign-in page; a route
// names its identity provider as another https origin (loopback only in a
// lab), with its own CA and name; only a single sign-on uses it.
func TestSingleSignOnRouteA273O1(t *testing.T) {
	sso := SignIn{Mode: SignInSSO, LoginPath: "/login", UsernameField: "username", PasswordField: "password"}
	if err := sso.Validate(); err != nil {
		t.Fatalf("a single sign-on: %v", err)
	}
	for name, bad := range map[string]SignIn{
		"no page":       {Mode: SignInSSO, UsernameField: "u", PasswordField: "p"},
		"same fields":   {Mode: SignInSSO, LoginPath: "/login", UsernameField: "p", PasswordField: "p"},
		"with a header": {Mode: SignInSSO, LoginPath: "/login", UsernameField: "u", PasswordField: "p", Header: "X-Token"},
	} {
		if bad.Validate() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	ca := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	route := Route{URL: "https://console.internal.example", SignInURL: "https://idp.internal.example", SignInCAPEM: ca, SignInServerName: "idp.internal.example"}
	if err := route.Validate(false); err != nil {
		t.Fatalf("a console with its identity provider: %v", err)
	}
	if !route.SignsInThrough(sso) || route.SignsInThrough(SignIn{Mode: SignInForm}) || (Route{URL: route.URL}).SignsInThrough(sso) {
		t.Fatal("only a single sign-on uses the route's identity provider, and it needs one")
	}
	for name, bad := range map[string]Route{
		"provider path":       {URL: route.URL, SignInURL: "https://idp.internal.example/realms/lab"},
		"provider over http":  {URL: route.URL, SignInURL: "http://idp.internal.example"},
		"provider is console": {URL: route.URL, SignInURL: "https://console.internal.example:443"},
		"CA without provider": {URL: route.URL, SignInCAPEM: ca},
		"name without one":    {URL: route.URL, SignInServerName: "idp.internal.example"},
		"loopback, no opt-in": {URL: route.URL, SignInURL: "https://127.0.0.1:9443"},
		"provider CA not PEM": {URL: route.URL, SignInURL: "https://idp.internal.example", SignInCAPEM: "not a certificate"},
	} {
		if bad.Validate(false) == nil {
			t.Fatalf("%s: accepted %+v", name, bad)
		}
	}
	if err := (Route{URL: "https://127.0.0.1:8443", SignInURL: "https://127.0.0.1:9443"}).Validate(true); err != nil {
		t.Fatalf("a lab console and provider: %v", err)
	}
}

// C0244: a template may name the console's sign-out page, which the gateway
// calls when the session ends; it lies under the console's path.
func TestC0244SignOutPage(t *testing.T) {
	form := SignIn{Mode: SignInForm, LoginPath: "/ui/login", UsernameField: "u", PasswordField: "p"}
	for name, tc := range map[string]struct {
		path, method string
		ok           bool
	}{
		"none": {"", "", true}, "get by default": {"/ui/logout", "", true}, "post": {"/ui/logout", SignOutPost, true}, "get": {"/ui/logout", SignOutGet, true},
		"method without a page": {"", SignOutPost, false}, "another method": {"/ui/logout", "delete", false},
		"the sign-in page": {"/ui/login", "", false}, "a query": {"/ui/logout?next=/", "", false}, "not a path": {"https://other/logout", "", false},
	} {
		s := form
		s.SignOutPath, s.SignOutMethod = tc.path, tc.method
		if err := s.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", name, err, tc.ok)
		}
	}
	for _, mode := range []SignIn{{Mode: SignInBasic}, {Mode: SignInHeader, Header: "X-Token"}} {
		mode.SignOutPath = "/logout"
		if mode.Validate() == nil {
			t.Errorf("a %s sign-in took a sign-out page", mode.Mode)
		}
	}
	under := Route{URL: "https://console.internal/ui/"}
	inside, outside := form, form
	inside.SignOutPath, outside.SignOutPath = "/ui/logout", "/admin/logout"
	if !under.SignsInWithin(inside) || under.SignsInWithin(outside) {
		t.Fatal("a sign-out page outside the console's path was accepted, or one inside refused")
	}
}
