// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/netsec"
)

// maxLogCABundle bounds the CA certificates a source may add for its logs.
const maxLogCABundle = 64 << 10

var errLogCABundle = errors.New("ca_bundle_pem must hold CA certificates in PEM and nothing else, at most 64 KiB")

// ValidateLogCABundle checks the CA certificates of a private log. The bundle
// is stored with the source, so anything that holds a key is refused.
func ValidateLogCABundle(bundle string) error {
	if bundle == "" {
		return nil
	}
	if len(bundle) > maxLogCABundle || strings.Contains(bundle, "PRIVATE KEY") {
		return errLogCABundle
	}
	if _, err := mtls.HTTPTransportWithSystemRootsAndCA([]byte(bundle)); err != nil {
		return errLogCABundle
	}
	return nil
}

// TrustLogCA makes a log client also accept certificates that chain to the
// bundle, beside the system's roots. Verification stays on, and so does the
// client's address policy.
func TrustLogCA(client *http.Client, bundle string) error {
	if bundle == "" {
		return nil
	}
	if err := ValidateLogCABundle(bundle); err != nil {
		return err
	}
	trusted, err := mtls.HTTPTransportWithSystemRootsAndCA([]byte(bundle))
	if err != nil {
		return errLogCABundle
	}
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		return errors.New("ctmonitor: the log client has no transport to add a CA to")
	}
	transport := base.Clone()
	if err := netsec.AdoptTLSConfig(transport, trusted); err != nil {
		return fmt.Errorf("ctmonitor: add the log CA: %w", err)
	}
	client.Transport = transport
	return nil
}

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
