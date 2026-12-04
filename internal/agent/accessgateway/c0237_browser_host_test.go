// SPDX-License-Identifier: BUSL-1.1

// C0237: a browser tunnel answers only on its own per-session localhost name,
// so a page on 127.0.0.1 or another session's name cannot ride the cookie or
// the bootstrap link. Non-browser kinds keep their loopback address.
package accessgateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestC0237BrowserTunnelLivesOnItsOwnLocalhostName(t *testing.T) {
	capability := localTunnelCapability("c0237-ticket")
	host := crypto.LocalTunnelBrowserHost(capability) + ":18080"
	otherHost := crypto.LocalTunnelBrowserHost(localTunnelCapability("c0237-other-ticket")) + ":18080"
	if host == otherHost {
		t.Fatal("two sessions share a browser host name")
	}
	bootstrap := func(h string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+h+"/?trstctl_tunnel="+capability, nil)
		req.Header.Set("Sec-Fetch-Site", "none")
		w := httptest.NewRecorder()
		if !refuseUntrustedTunnelRequest(w, req, capability, tunnelBrowser) {
			t.Fatalf("bootstrap on %s was passed upstream", h)
		}
		return w
	}
	for _, h := range []string{"127.0.0.1:18080", "localhost:18080"} {
		if w := bootstrap(h); w.Code != http.StatusForbidden || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("bootstrap on %s = %d cookie %q, want 403 and no cookie", h, w.Code, w.Header().Get("Set-Cookie"))
		}
	}
	w := bootstrap(host)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("bootstrap on the session host = %d, want 303", w.Code)
	}
	response := w.Result()
	defer func() { _ = response.Body.Close() }()
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Value != capability {
		t.Fatalf("bootstrap cookie = %v", cookies)
	}
	for _, h := range []string{"127.0.0.1:18080", otherHost} {
		req := httptest.NewRequest(http.MethodGet, "http://"+h+"/resource", nil)
		req.AddCookie(cookies[0])
		rec := httptest.NewRecorder()
		if !refuseUntrustedTunnelRequest(rec, req, capability, tunnelBrowser) || rec.Code != http.StatusForbidden {
			t.Fatalf("cookie on host %s = %d, want refused with 403", h, rec.Code)
		}
	}
	good := httptest.NewRequest(http.MethodGet, "http://"+host+"/resource", nil)
	good.AddCookie(cookies[0])
	if refuseUntrustedTunnelRequest(httptest.NewRecorder(), good, capability, tunnelBrowser) {
		t.Fatal("the cookie on the session host was refused")
	}
	header := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/resource", nil)
	header.Header.Set("X-Trstctl-Tunnel-Token", capability)
	if refuseUntrustedTunnelRequest(httptest.NewRecorder(), header, capability, tunnelHTTPHeader) {
		t.Fatal("a header-kind tunnel request on 127.0.0.1 was refused")
	}
}
