// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/enrollmentdiag"
)

// statusError carries the HTTP status that a CA answered with.
type statusError struct {
	error
	status int
}

func (e statusError) Unwrap() error { return e.error }

// WithStatus records the HTTP status of a CA's answer on err.
func WithStatus(status int, err error) error { return statusError{err, status} }

// IsFinalRefusal reports a CA's answer that does not change by waiting: a refused
// request, name, policy or sign-in. A busy, rate-limited or failing CA is not one.
func IsFinalRefusal(err error) bool {
	if errors.Is(err, ErrRequestRefused) {
		return true
	}
	var answered statusError
	if !errors.As(err, &answered) {
		return false
	}
	switch answered.status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// IsRefusedIssue reports an observed issuance that ended on the CA's refusal and not on
// waiting for it.
func IsRefusedIssue(err error) bool {
	var classified interface{ SafeDeliveryClass() string }
	if !errors.As(err, &classified) {
		return false
	}
	// Vault's refusals keep their own answer, which leads to the audit record.
	return classified.SafeDeliveryClass() == enrollmentdiag.ExternalRefused
}

// classifyRefusal gives a final refusal its class. An adapter's own signing class, which
// recovery depends on, stays.
func classifyRefusal(err error) error {
	var classified interface{ SafeDeliveryClass() string }
	if !IsFinalRefusal(err) || errors.As(err, &classified) && enrollmentdiag.ExternalSigningClass(classified.SafeDeliveryClass()) != "" {
		return err
	}
	return safeExternalIssueError(enrollmentdiag.ExternalRefused, "external CA refused the request", err)
}
