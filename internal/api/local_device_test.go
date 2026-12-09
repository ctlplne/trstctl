// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// mintDeviceCookie builds a device cookie value the way the server does, from
// chosen fields, so a test can present forged, expired and foreign cookies.
func mintDeviceCookie(a *API, id, accountKey, epoch string, exp int64) string {
	tag := deviceAccountTag(accountKey)
	return strings.Join([]string{deviceCookieVersion, id, tag, epoch,
		strconv.FormatInt(exp, 10), a.deviceMAC(id, tag, epoch, exp)}, ".")
}

func deviceRequest(a *API, value string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://trstctl.test/auth/local/login", nil)
	r.AddCookie(&http.Cookie{Name: a.deviceCookieName(), Value: value}) // #nosec G124 -- a request cookie built by a test; attributes apply only to Set-Cookie responses (CWE-1004)
	return r
}

// A device cookie counts only when its MAC is ours, it has not expired, and it
// was issued for this account at this credential. Anything else is no cookie.
func TestDeviceCookieForgedExpiredForeignAndStaleAreTreatedAsNone(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	key := DeriveLocalDeviceKey([]byte("0123456789abcdef0123456789abcdef"))
	a := &API{auth: &AuthConfig{}, localSignIn: &localSignIn{cfg: LocalSignInConfig{DeviceKey: key}}}
	other := &API{auth: &AuthConfig{}, localSignIn: &localSignIn{cfg: LocalSignInConfig{DeviceKey: DeriveLocalDeviceKey([]byte("another secret another secret 32"))}}}
	const id, account, foreign = "AAAAAAAAAAAAAAAAAAAAAA", "acct-ref-admin", "acct-ref-someone-else"
	revision := "first-set-event"
	epoch := crypto.SHA256Hex([]byte(revision))
	exp := now.Add(24 * time.Hour).Unix()
	good := mintDeviceCookie(a, id, account, epoch, exp)

	if d := a.presentedDeviceCookie(deviceRequest(a, good), now); d == nil || !d.fits(account, revision) {
		t.Fatal("a valid device cookie was not accepted")
	}
	cases := map[string]string{
		"tampered mac":      good[:len(good)-2] + "AA",
		"tampered id":       strings.Replace(good, id, "BBBBBBBBBBBBBBBBBBBBBB", 1),
		"another key":       mintDeviceCookie(other, id, account, epoch, exp),
		"expired":           mintDeviceCookie(a, id, account, epoch, now.Add(-time.Second).Unix()),
		"garbage":           "not-a-cookie",
		"wrong version":     strings.Replace(good, "v2.", "v1.", 1),
		"extra field":       good + ".x",
		"empty":             "",
		"oversized":         strings.Repeat("a", 300),
		"expiry edited":     strings.Replace(good, strconv.FormatInt(exp, 10), strconv.FormatInt(exp+86400*365, 10), 1),
		"epoch edited down": strings.Replace(good, epoch, strings.Repeat("0", 64), 1),
	}
	for name, v := range cases {
		if d := a.presentedDeviceCookie(deviceRequest(a, v), now); d != nil {
			t.Errorf("%s: a cookie that must be ignored was accepted: %+v", name, d)
		}
	}
	// A real cookie of another account, or one issued before the credential changed.
	d := a.presentedDeviceCookie(deviceRequest(a, good), now)
	if d.fits(foreign, revision) {
		t.Error("a cookie issued for one account fit another account")
	}
	if d.fits(account, "later-set-event-at-identical-time") {
		t.Error("a cookie survived a credential change (passphrase change or reset)")
	}
	// With no key configured device cookies are off.
	off := &API{auth: &AuthConfig{}, localSignIn: &localSignIn{}}
	if off.presentedDeviceCookie(deviceRequest(a, good), now) != nil {
		t.Error("device cookies worked with no key")
	}
}

func TestDeviceCookieNameCarriesTheHostPrefixUnderTLS(t *testing.T) {
	plain := &API{auth: &AuthConfig{}}
	tls := &API{auth: &AuthConfig{Secure: true}}
	if plain.deviceCookieName() != "trstctl_device" || tls.deviceCookieName() != "__Host-trstctl_device" {
		t.Fatalf("names %q %q", plain.deviceCookieName(), tls.deviceCookieName())
	}
}

func TestClaimPeerIsLoopbackJudgesThePeerNeverAHeader(t *testing.T) {
	req := func(remote string, hdr ...string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/setup/claim", nil)
		r.RemoteAddr = remote
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		return r
	}
	for name, tc := range map[string]struct {
		r    *http.Request
		want bool
	}{
		"loopback peer":               {req("127.0.0.1:5000"), true},
		"loopback v6 peer":            {req("[::1]:5000"), true},
		"remote peer":                 {req("203.0.113.9:5000"), false},
		"remote peer claims loopback": {req("203.0.113.9:5000", "X-Forwarded-For", "127.0.0.1"), false},
		"same-host proxy, XFF":        {req("127.0.0.1:5000", "X-Forwarded-For", "203.0.113.9"), false},
		"same-host proxy, Forwarded":  {req("127.0.0.1:5000", "Forwarded", "for=203.0.113.9"), false},
		"same-host proxy, X-Real-IP":  {req("127.0.0.1:5000", "X-Real-IP", "203.0.113.9"), false},
		"garbage peer":                {req("not-an-address"), false},
	} {
		if got := claimPeerIsLoopback(tc.r); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
