// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/cloudanswer"
	"trstctl.com/trstctl/internal/netsec"
)

// AnsweredError is a failed operation in which the target answered with a refusal or an
// error. The host records it from the exchange itself, so it holds also for a connector
// that runs in the sandbox and returns only text.
type AnsweredError struct {
	cause error
	// Answer is what the target said, cleaned and bounded.
	Answer string
	// refused says that the target turned the last request down (a 4xx answer), and
	// changedBefore that an earlier request of the same operation may have changed it.
	refused, changedBefore bool
}

func (e *AnsweredError) Error() string {
	return strings.ReplaceAll(e.cause.Error(), " (response body redacted)", "") + ": " + e.Answer
}

func (e *AnsweredError) Unwrap() error { return e.cause }

// Answer is what the target said about a failed operation, or "".
func Answer(err error) string {
	var answered *AnsweredError
	if errors.As(err, &answered) {
		return answered.Answer
	}
	return ""
}

// Unchanged reports whether a failed operation certainly left the target as it was: no
// request reached it, or it turned the request down and no earlier one could have changed
// anything.
func Unchanged(err error) bool {
	if _, proven := NotContacted(err); proven {
		return true
	}
	var answered *AnsweredError
	return errors.As(err, &answered) && answered.refused && !answered.changedBefore
}

// exchangeRecorder remembers, for one operation, the last request that got no response, the
// last answer that was not a success and whether anything may have changed the target.
type exchangeRecorder struct {
	*httpOps
	failure                        error
	answer                         string
	refused, changed, changedFirst bool
}

func (o *exchangeRecorder) Request(req *http.Request) (*http.Response, error) {
	reads := readsOnly(req)
	traced, sent := netsec.TraceSend(req.Context())
	resp, err := o.httpOps.Request(req.WithContext(traced))
	if err != nil {
		o.failure = err
		// An unanswered write may have been applied.
		// What an earlier request was told says nothing about this one.
		if !reads && !sent.BeforeSend(err) {
			o.changed, o.answer, o.refused = true, "", false
		}
		return resp, err
	}
	if resp.StatusCode < 300 {
		// A write that succeeded makes an earlier refusal, such as of a probe, no longer the
		// cause of a later failure.
		if !reads {
			o.changed, o.answer, o.refused = true, "", false
		}
		return resp, nil
	}
	head, readErr := io.ReadAll(io.LimitReader(resp.Body, cloudanswer.ReadLimit))
	if readErr == nil {
		o.answer = cloudanswer.Reason(resp.StatusCode, resp.Header, head,
			[]byte(req.Header.Get("Authorization")), []byte(req.Header.Get("X-Amz-Security-Token")))
		o.refused = resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout
		o.changedFirst = o.changed
		if !o.refused && !reads {
			o.changed = true
		}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	return resp, nil
}

// readsOnly reports a request that cannot change the target. A sign-in opens a session and
// changes nothing that a delivery writes.
func readsOnly(req *http.Request) bool {
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		return true
	}
	if _, op, named := strings.Cut(req.Header.Get("X-Amz-Target"), "."); named {
		return hasAnyPrefix(op, "List", "Get", "Describe")
	}
	path := strings.ToLower(req.URL.Path)
	for _, signIn := range []string{"/login", "/authn/", "/axapi/v3/auth", "/oauth2/", "/token"} {
		if strings.Contains(path, signIn) {
			return true
		}
	}
	query := req.URL.Query()
	return query.Get("type") == "keygen" || query.Get("action") == "get"
}

func hasAnyPrefix(value string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(value, p) {
			return true
		}
	}
	return false
}

// traceExchange runs one operation over ops and attaches to its failure what the host saw:
// that no request byte left (NotContactedError), or what the target answered. Only ops that
// reach their target through net/http can prove either: file, exec and raw-socket operations
// leave no trace, so their failures stay uncertain.
func traceExchange(ctx context.Context, ops Ops, run func(context.Context, Ops) error) error {
	client, httpOnly := ops.(*httpOps)
	if !httpOnly {
		return run(ctx, ops)
	}
	traced, sent := netsec.TraceSend(ctx)
	recording := &exchangeRecorder{httpOps: client}
	err := run(traced, recording)
	if err == nil {
		return nil
	}
	if sent.BeforeSend(err) {
		reason := recording.failure
		if reason == nil {
			reason = err
		}
		return &NotContactedError{cause: err, reason: reason}
	}
	if recording.answer != "" {
		return &AnsweredError{cause: err, Answer: recording.answer, refused: recording.refused, changedBefore: recording.changedFirst}
	}
	return err
}
