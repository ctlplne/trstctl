// SPDX-License-Identifier: BUSL-1.1

package auditsink

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
)

// The reasons a feed could not be delivered. They are fixed words, so that they can be stored
// and shown: the error they come from can name an address or a reference.
const (
	FailureSource            = "collector_source_unavailable" // #nosec G101 -- codes that are shown to people, no credentials (CWE-798)
	FailureCredential        = "credential_unavailable"
	FailureReceiverCA        = "receiver_ca_unreadable"
	FailureClientCertificate = "client_certificate_unreadable"
	FailureNameNotFound      = "receiver_name_not_found"
	FailureConnectionRefused = "receiver_refused_connection"
	FailureUntrusted         = "receiver_certificate_untrusted"
	FailureTLS               = "tls_handshake_failed"
	FailureEndpoint          = "endpoint_refused"
	FailureRecordsRefused    = "collector_rejected_records"
	FailureHTTP              = "collector_http_error"
	FailureTimeout           = "collector_timeout"
	FailureTransport         = "collector_transport_error"
	// FailureSuperseded ends a batch that was queued with settings that changed since.
	FailureSuperseded = "superseded_by_new_settings"
)

// FailureReasons is every word FailureReason can answer.
func FailureReasons() []string {
	return []string{
		FailureSource, FailureCredential, FailureReceiverCA, FailureClientCertificate, FailureNameNotFound,
		FailureConnectionRefused, FailureUntrusted, FailureTLS, FailureEndpoint, FailureRecordsRefused,
		FailureHTTP, FailureTimeout, FailureTransport,
	}
}

// FailureReason says why a delivery failed.
func FailureReason(err error) string {
	if err == nil {
		return "retry_exhausted"
	}
	var (
		lookup  *net.DNSError
		timeout net.Error
	)
	text := strings.ToLower(err.Error())
	says := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(text, part) {
				return true
			}
		}
		return false
	}
	switch {
	case says("collector source", "collector commitment"):
		return FailureSource
	case says("no ca certificates found"):
		return FailureReceiverCA
	case says("client certificate bundle"):
		return FailureClientCertificate
	case says("credential reference", "audit feed credential"):
		return FailureCredential
	case says("endpoint rejected", "ssrf guard", "egress"):
		return FailureEndpoint
	case says("bulk items"):
		return FailureRecordsRefused
	case says("http status"):
		return FailureHTTP
	case errors.As(err, &lookup) || says("no such host"):
		return FailureNameNotFound
	case errors.Is(err, syscall.ECONNREFUSED) || says("connection refused"):
		return FailureConnectionRefused
	case says("x509:"):
		return FailureUntrusted
	case says("tls:"):
		return FailureTLS
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) || says("deadline", "timeout"):
		return FailureTimeout
	default:
		return FailureTransport
	}
}
