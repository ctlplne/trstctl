// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/netsec"
)

// challengeFailure explains why an http-01 or tls-alpn-01 check failed. It
// returns nil for a failure it cannot place, which keeps the generic answer.
// network is what the check could reach and which resolver it asked.
func challengeFailure(challengeType, domain string, err error, network ValidationNetwork) *enrollmentdiag.ChallengeFailure {
	port := 80
	if challengeType == ChallengeTLSALPN01 {
		port = 443
	} else if challengeType != ChallengeHTTP01 {
		return nil
	}
	f := &enrollmentdiag.ChallengeFailure{Challenge: challengeType, Name: domain, Port: port, Err: err}
	var blocked *netsec.BlockedAddressError
	var dnsErr *net.DNSError
	var status *httpStatusError
	var stage *tlsprobe.StageError
	switch {
	case errors.As(err, &blocked):
		f.Address = blocked.Host
		f.Kind = enrollmentdiag.FailureAddressPrivate
		if ip := net.ParseIP(blocked.Host); ip != nil && netsec.HardBlockedIP(ip) {
			f.Kind = enrollmentdiag.FailureAddressRefused
		}
	case errors.Is(err, netsec.ErrSSRFBlocked):
		f.Kind = enrollmentdiag.FailureStatus
		f.Observed = "a redirect to another host, which validation does not follow"
	case errors.As(err, &dnsErr):
		// The error names the system's DNS server even when another one was asked.
		f.Kind, f.Err, f.Resolver = enrollmentdiag.FailureLookup, errors.New(dnsErr.Err), network.ResolverAddr
	case errors.As(err, &status):
		f.Kind = enrollmentdiag.FailureStatus
		f.Observed = fmt.Sprintf("status %d %s", status.status, http.StatusText(status.status))
	case errors.Is(err, errKeyAuthMismatch), errors.As(err, new(tlsALPNResponseError)):
		f.Kind = enrollmentdiag.FailureResponse
	case errors.As(err, &stage) && stage.Stage != tlsprobe.StageDial:
		f.Kind = enrollmentdiag.FailureResponse
	case isConnectionError(err):
		f.Kind = enrollmentdiag.FailureConnect
	default:
		return nil
	}
	switch f.Kind {
	case enrollmentdiag.FailureConnect, enrollmentdiag.FailureStatus, enrollmentdiag.FailureResponse:
		f.Public = !network.own() // no other address was allowed
	}
	return f
}

func isConnectionError(err error) bool {
	var netErr net.Error
	var opErr *net.OpError
	var urlErr *url.Error
	return errors.As(err, &opErr) || (errors.As(err, &netErr) && netErr.Timeout()) || errors.As(err, &urlErr)
}
