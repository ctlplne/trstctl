// SPDX-License-Identifier: BUSL-1.1

package connector

import "errors"

// NotContactedError is a failure proven to have stopped before any request
// reached the target: the connector could not be built (its configuration, a
// credential reference, its sandbox), or an API connector never got a
// connection to write to (name resolution, a refused connection, TLS, the
// outbound policy). Nothing changed at the target, so the same delivery may run
// again, whatever the connector's replay safety.
type NotContactedError struct {
	cause error
	// reason is the host's own account: the build error, or the transport error
	// of the request that was never written. No remote side has spoken yet, so
	// it carries none of its text.
	reason error
}

func (e *NotContactedError) Error() string { return e.cause.Error() }
func (e *NotContactedError) Unwrap() error { return e.cause }

// NotContacted reports whether err proves the target was not contacted, and
// why the attempt stopped.
func NotContacted(err error) (reason string, proven bool) {
	var proof *NotContactedError
	if !errors.As(err, &proof) {
		return "", false
	}
	return proof.reason.Error(), true
}

// notBuilt marks a connector that could not be built for its target.
func notBuilt(err error) error { return &NotContactedError{cause: err, reason: err} }
