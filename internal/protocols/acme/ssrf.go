// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"net"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/netsec"
)

// The ACME HTTP-01 challenge identifier is attacker-influenced, so a CA that
// fetched it unguarded could be coerced into reaching internal endpoints — classic
// CA SSRF (SEC-006). The guard is the shared internal/netsec implementation, which
// the notification/connector channels also use (SEC-008) so the denylist cannot
// drift between call sites. These thin aliases preserve the package-local names the
// validator and its tests already use.

// ErrSSRFBlocked is returned when an outbound challenge fetch targets a blocked
// (non-public) address. It is netsec.ErrSSRFBlocked, re-exported for the ACME
// package's callers and tests.
var ErrSSRFBlocked = netsec.ErrSSRFBlocked

// blockedIP reports whether ip is in the SSRF denylist (delegates to netsec).
func blockedIP(ip net.IP) bool { return netsec.BlockedIP(ip) }

// ssrfSafeClient returns the SSRF-safe HTTP client for HTTP-01 validation.
func ssrfSafeClient(timeout time.Duration) *http.Client {
	return netsec.SafeClientWithOptions(timeout, netsec.SafeClientOptions{ExactNames: true})
}

// loopbackOnlyClient is the client behind HTTP01Validator.AllowPrivateTargets. It
// is not an unguarded client: it can physically dial only loopback, so the
// conformance escape hatch cannot reach RFC-1918, link-local, or public targets
// even if it were ever set outside a test (SEC-005).
func loopbackOnlyClient(timeout time.Duration) *http.Client {
	return netsec.InsecureLoopbackClient(timeout)
}
