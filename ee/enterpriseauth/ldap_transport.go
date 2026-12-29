// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/netsec"
)

// ldapTrust is how a directory connection is protected: TLS from the first
// byte (ldaps://), StartTLS on ldap://, or plaintext only on loopback. CAPEM
// replaces the system roots for a directory under a private CA.
type ldapTrust struct {
	CAPEM    []byte
	StartTLS bool
}

// dialLDAPWithTrust gives every credentialed Enterprise directory call the
// crypto boundary's runtime distrust check. The only plaintext exception is
// the existing local OpenLDAP test mode, and it cannot reach a remote host.
func dialLDAPWithTrust(endpoint string, timeout time.Duration, trust ldapTrust) (*ldap.Conn, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("enterpriseauth: LDAP endpoint has no authority")
	}
	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: timeout})}
	config := mtls.DirectoryClientTLSConfig(false)
	config.ServerName = parsed.Hostname()
	if len(trust.CAPEM) > 0 {
		pinned, err := mtls.DirectoryClientTLSConfigPinned(trust.CAPEM, parsed.Hostname())
		if err != nil {
			return nil, fmt.Errorf("enterpriseauth: LDAP CA file: %w", err)
		}
		config = pinned
	}
	switch parsed.Scheme {
	case "ldaps":
		opts = append(opts, ldap.DialWithTLSConfig(config))
		return ldap.DialURL(endpoint, opts...)
	case "ldap":
		if !trust.StartTLS {
			if !netsec.IsLoopbackHost(parsed.Hostname()) {
				return nil, errors.New("enterpriseauth: plaintext LDAP is allowed only on loopback; use ldaps:// or auth.ldap.start_tls")
			}
			return ldap.DialURL(endpoint, opts...)
		}
		conn, err := ldap.DialURL(endpoint, opts...)
		if err != nil {
			return nil, err
		}
		// Nothing is sent before the upgrade: a failed StartTLS closes the
		// connection instead of falling back to plaintext.
		if err := conn.StartTLS(config); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("enterpriseauth: LDAP StartTLS: %w", err)
		}
		return conn, nil
	default:
		return nil, errors.New("enterpriseauth: LDAP endpoint must use ldap or ldaps")
	}
}
