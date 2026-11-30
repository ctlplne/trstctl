// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"errors"
	"net/url"
	"strings"
)

// ValidateLogBaseURL requires a fixed CT log origin and path before API paths
// are appended by the fetcher.
func ValidateLogBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("CT log URL must be an absolute http(s) base URL without credentials, query, or fragment")
	}
	return nil
}
