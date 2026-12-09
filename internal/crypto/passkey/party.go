// SPDX-License-Identifier: BUSL-1.1

// Package passkey verifies WebAuthn responses made by the local administrator's browser.
package passkey

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var ErrOrigin = errors.New("passkeys need an HTTPS server name, or localhost")

// Party binds one browser origin, including its port, to one server hostname.
type Party struct {
	origin string
	id     string
}

func (p Party) Origin() string { return p.origin }
func (p Party) ID() string     { return p.id }

func PartyForOrigin(raw string) (Party, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return Party{}, ErrOrigin
	}
	host, err := idna.Lookup.ToASCII(strings.ToLower(u.Hostname()))
	if err != nil || host == "" || strings.HasSuffix(host, ".") || strings.HasSuffix(u.Host, ":") {
		return Party{}, ErrOrigin
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return Party{}, ErrOrigin
	}
	// Browsers also accept abbreviated or hexadecimal IPv4 literals. They
	// canonicalize them to an address before exposing the calling origin.
	last := host[strings.LastIndexByte(host, '.')+1:]
	if _, err := strconv.ParseUint(last, 10, 64); err == nil || strings.HasPrefix(last, "0x") {
		return Party{}, ErrOrigin
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if host != "localhost" && suffix == host && (icann || strings.Contains(host, ".")) {
		return Party{}, ErrOrigin
	}
	localHTTP := u.Scheme == "http" && host == "localhost"
	if u.Scheme != "https" && !localHTTP {
		return Party{}, ErrOrigin
	}
	authority := host
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return Party{}, ErrOrigin
		}
		defaultPort := u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80
		if !defaultPort {
			authority += ":" + strconv.FormatUint(n, 10)
		}
	}
	return Party{origin: u.Scheme + "://" + authority, id: host}, nil
}
