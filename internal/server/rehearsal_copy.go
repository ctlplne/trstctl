// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
)

// wrapRehearsalCopy refuses every change on a rehearsal copy. Some requests act
// on the outside world while they are answered, so a copy that is only looked at
// must not take them. Signing in and out, and the revocation status questions
// that are asked with POST, change nothing outside.
func wrapRehearsalCopy(next http.Handler, rehearsal bool) http.Handler {
	if !rehearsal {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		switch {
		case r.Method == http.MethodGet, r.Method == http.MethodHead, r.Method == http.MethodOptions,
			strings.HasPrefix(p, "/auth/"), strings.HasPrefix(p, "/ocsp/"):
			next.ServeHTTP(w, r)
		default:
			_ = problem.New(http.StatusForbidden,
				"this is a rehearsal copy of an installation: it can be looked at, not changed. Make the change on the original").Write(w)
		}
	})
}
