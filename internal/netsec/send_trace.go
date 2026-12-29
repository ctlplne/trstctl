// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"context"
	"errors"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

// SendStep names the step of an HTTP exchange at which a failure stopped. It
// is the closed set a person can act on; the error text never leaves the trace.
type SendStep string

const (
	// StepNone means the trace saw no failing step.
	StepNone SendStep = ""
	// StepLookup is a name that did not resolve.
	StepLookup SendStep = "lookup"
	// StepConnect is an address that did not answer.
	StepConnect SendStep = "connect"
	// StepTLS is a secure handshake that did not finish.
	StepTLS SendStep = "tls"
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

	mu        sync.Mutex
	target    string
	step      SendStep
	connected bool // the request has its connection, secure if it has to be
}

// Target is the host and port of the last connection the traced requests
// asked for, never the path or query of the address. It is empty before any
// request started.
func (t *SendTrace) Target() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.target
}

// FailedStep is the step of the exchange that failed, or StepNone.
func (t *SendTrace) FailedStep() SendStep {
	if t == nil {
		return StepNone
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.step
}

func (t *SendTrace) fail(step SendStep) {
	t.mu.Lock()
	t.step = step
	t.mu.Unlock()
}

// TraceSend returns ctx extended with a SendTrace. An existing client trace on
// ctx keeps working: httptrace composes hooks.
func TraceSend(ctx context.Context) (context.Context, *SendTrace) {
	t := &SendTrace{}
	mark := func() { t.written.Add(1) }
	ct := &httptrace.ClientTrace{
		GetConn: func(hostPort string) {
			t.attempts.Add(1)
			t.mu.Lock()
			t.target = hostPort
			t.step, t.connected = StepNone, false
			t.mu.Unlock()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if info.Err != nil {
				t.fail(StepLookup)
			}
		},
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				t.fail(StepConnect)
				return
			}
			// A later address of the same name answered: the earlier refusal no longer matters.
			t.mu.Lock()
			if t.step == StepConnect {
				t.step = StepNone
			}
			t.mu.Unlock()
		},
		// A handshake that began and gave the request no connection did not finish, whether
		// the other side refused it or never answered.
		TLSHandshakeStart: func() {
			t.mu.Lock()
			if !t.connected {
				t.step = StepTLS
			}
			t.mu.Unlock()
		},
		GotConn: func(httptrace.GotConnInfo) {
			t.mu.Lock()
			t.step, t.connected = StepNone, true
			t.mu.Unlock()
		},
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
