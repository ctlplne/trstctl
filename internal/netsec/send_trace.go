// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"context"
	"errors"
	"net/http/httptrace"
	"sync/atomic"
)

// ErrHTTPPolicyBlocked marks a local HTTP destination refusal. Callers can
// discard a transport error containing a sensitive URL while preserving the
// refusal. Only the trace can rule out an earlier write, e.g. on a redirect.
var ErrHTTPPolicyBlocked = errors.New("outbound HTTP policy refused the destination")

// SendTrace records, for every net/http request issued under its context,
// whether any request byte could have reached the remote side. It is the one
// central proof behind "this failure happened before the receiver was asked to
// do anything": the outbox attaches one to each delivery attempt, and the
// notification dispatcher attaches one per channel, so no HTTP client needs its
// own bookkeeping.
//
// The evidence is conservative. A request counts as possibly sent as soon as
// the transport begins writing a header field, so a connect-phase failure (DNS,
// refused, no route, connect timeout, TLS handshake including certificate
// verification and the runtime distrust list, a dial refused by the egress or
// SSRF policy) proves no request byte was written, while a reset after the
// write, a read timeout or a context deadline during the exchange does not.
// Traffic that does not go through net/http under this context (SMTP, LDAP,
// KMIP, DNS update, SSH, PKCS#11) produces no events, so it is never classified
// by this trace.
type SendTrace struct {
	attempts atomic.Int64
	written  atomic.Int64
}

// TraceSend returns ctx extended with a SendTrace. An existing client trace on
// ctx keeps working: httptrace composes hooks.
func TraceSend(ctx context.Context) (context.Context, *SendTrace) {
	t := &SendTrace{}
	mark := func() { t.written.Add(1) }
	ct := &httptrace.ClientTrace{
		GetConn:              func(string) { t.attempts.Add(1) },
		WroteHeaderField:     func(string, []string) { mark() },
		WroteHeaders:         mark,
		WroteRequest:         func(httptrace.WroteRequestInfo) { mark() },
		GotFirstResponseByte: mark,
	}
	return httptrace.WithClientTrace(ctx, ct), t
}

// BeforeSend reports that err is a failure that provably occurred before any
// request byte reached the remote side: at least one HTTP request was started
// under the traced context and none was written, or the error is an egress
// policy refusal and nothing was written. A nil receiver or a nil err reports
// false.
func (t *SendTrace) BeforeSend(err error) bool {
	if t == nil || err == nil || t.written.Load() != 0 {
		return false
	}
	return t.attempts.Load() > 0 || errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrHTTPPolicyBlocked)
}
