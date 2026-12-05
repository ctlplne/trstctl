// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
)

// CommercialWriteGate refuses state-changing requests under a set of path
// prefixes while its feature is read-only (C0431). The tagged attach seam
// (attachEE) builds one gate per licensed feature; core never reads the license
// itself, it only asks Writable at request time. Reads, health and login paths
// are never listed, so an expired license narrows writes without a lockout.
type CommercialWriteGate struct {
	// Prefixes are cleaned URL path prefixes the gate guards.
	Prefixes []string
	// Allow lists exact cleaned paths under a prefix that stay open, such as
	// revoking or zeroizing a key after the license lapses.
	Allow []string
	// AllowMethods lists methods that stay open under the prefixes, such as
	// DELETE for removing a credential holder after the license lapses.
	AllowMethods []string
	// AllowSuffixes lists final path segments ("/pause") that stay open under
	// the prefixes, for per-resource actions that only stop or preserve work.
	AllowSuffixes []string
	// Writable reports whether the feature's license is fully enabled now.
	Writable func() bool
}

// wrapCommercialWriteGates returns next unchanged when no gate is attached.
func wrapCommercialWriteGates(next http.Handler, gates []CommercialWriteGate) http.Handler {
	if len(gates) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		p := path.Clean("/" + r.URL.Path)
		for _, g := range gates {
			if !g.Refuses(r.Method, p) {
				continue
			}
			_ = problem.New(http.StatusForbidden,
				"commercial license is read-only after its renewal grace period; renew the license to mutate commercial state").Write(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Refuses reports whether the gate blocks method on the cleaned path now.
func (g CommercialWriteGate) Refuses(method, p string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return g.Writable != nil && g.matches(method, path.Clean("/"+p)) && !g.Writable()
}

func (g CommercialWriteGate) matches(method, p string) bool {
	for _, m := range g.AllowMethods {
		if method == m {
			return false
		}
	}
	for _, a := range g.Allow {
		if p == a {
			return false
		}
	}
	for _, suffix := range g.AllowSuffixes {
		if strings.HasSuffix(p, suffix) {
			return false
		}
	}
	for _, prefix := range g.Prefixes {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}
