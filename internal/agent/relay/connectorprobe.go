// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"net"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// VerifyProtocolKey is the destination setting that names the protocol a listener speaks
// before TLS, where the destination's kind and the port do not say it.
const VerifyProtocolKey = "verify_protocol"

// verifyProtocols are the values of that setting. tls means TLS from the first byte.
var verifyProtocols = map[string]tlsprobe.PreHandshake{
	"tls":        nil,
	"smtp":       tlsprobe.SMTPStartTLS,
	"imap":       tlsprobe.IMAPStartTLS,
	"pop3":       tlsprobe.POP3StartTLS,
	"ldap":       tlsprobe.LDAPStartTLS,
	"postgresql": tlsprobe.PostgresSSLRequest,
	"mysql":      tlsprobe.MySQLSSLRequest,
}

// wellKnownStartTLSPorts are the ports whose listener starts in plain text.
var wellKnownStartTLSPorts = map[string]string{
	"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3", "389": "ldap",
}

// KnownVerifyProtocol reports whether value can be given to verify_protocol.
func KnownVerifyProtocol(value string) bool {
	_, known := verifyProtocols[value]
	return known
}

// verifyProtocolOf reads the setting from a destination's configuration.
func verifyProtocolOf(config json.RawMessage) string {
	var set struct {
		Protocol string `json:"verify_protocol"`
	}
	if json.Unmarshal(config, &set) != nil {
		return ""
	}
	return set.Protocol
}

// listenerNegotiation is what every check does before the TLS handshake. The destination's
// setting decides; without one, PostgreSQL and MySQL follow their connector on any port and
// a well-known plain-text port names the rest. Nil means TLS from the first byte.
func listenerNegotiation(connector, address, protocol string) tlsprobe.PreHandshake {
	if negotiate, set := verifyProtocols[protocol]; set {
		return negotiate
	}
	if connector == "postgresql" || connector == "mysql" {
		return verifyProtocols[connector]
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	return verifyProtocols[wellKnownStartTLSPorts[port]]
}
