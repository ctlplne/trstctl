// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net/http"
	"net/netip"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
)

// wrapRehearsalCopy refuses every change on a rehearsal copy. Some requests act
// on the outside world while they are answered, so a copy that is only looked at
// must not take them. Signing in and out, and the revocation status questions
// that are asked with POST, change nothing outside. The other routes under
// /auth/ do: a directory password change writes to the real directory.
func wrapRehearsalCopy(next http.Handler, rehearsal bool) http.Handler {
	if !rehearsal {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		switch {
		case r.Method == http.MethodGet, r.Method == http.MethodHead, r.Method == http.MethodOptions,
			r.Method == http.MethodPost && rehearsalSignInPaths[p], strings.HasPrefix(p, "/ocsp/"):
			next.ServeHTTP(w, r)
		default:
			_ = problem.New(http.StatusForbidden,
				"this is a rehearsal copy of an installation: it can be looked at, not changed. Make the change on the original").Write(w)
		}
	})
}

// rehearsalSignInPaths are the POST routes that only open or end a session.
var rehearsalSignInPaths = map[string]bool{
	"/auth/local/login":                true,
	"/auth/local/passkey/login/begin":  true,
	"/auth/local/passkey/login/finish": true,
	"/auth/ldap/login":                 true,
	"/auth/saml/acs":                   true,
	"/auth/saml/slo":                   true,
	"/auth/logout":                     true,
}

// errRehearsalCopyEgress is what a page or a request reads when it would have
// asked an outside system.
var errRehearsalCopyEgress = errors.New("this is a rehearsal copy: it asks no outside system")

// rehearsalEgress is the process egress policy of a rehearsal copy. It refuses
// every destination, so that looking at a page cannot reach a certificate
// authority, a responder or a cloud account with the original's credentials.
// Signing in through OIDC, LDAP and NTLM does not go through this policy.
type rehearsalEgress struct{}

func (rehearsalEgress) CheckHost(string) error     { return errRehearsalCopyEgress }
func (rehearsalEgress) CheckAddr(netip.Addr) error { return errRehearsalCopyEgress }
