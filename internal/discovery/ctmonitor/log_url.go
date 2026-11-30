// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// ValidateLogBaseURL requires an HTTPS CT log origin with a fixed path before
// the fetcher appends API paths. Local fixture tests may use loopback HTTP.
func ValidateLogBaseURL(raw string, allowLoopbackHTTP ...bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("CT log URL must be an absolute http(s) base URL without credentials, query, or fragment")
	}
	if u.Scheme == "http" {
		address, err := netip.ParseAddr(u.Hostname())
		if len(allowLoopbackHTTP) == 0 || !allowLoopbackHTTP[0] || err != nil || !address.IsLoopback() {
			return errors.New("CT log URL must use https")
		}
	}
	return nil
}
