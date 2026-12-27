// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Refusal is one host call a module did not get its way with: the operation,
// the address it named and why. Every reason is a sentence the host or the
// caller's HTTP service wrote, never text of the module or of the other side.
type Refusal struct {
	Operation string
	Address   string
	Reason    string
	// NotGranted marks an operation outside the module's grant.
	NotGranted bool
}

// Sentence is the refusal in one line.
func (r Refusal) Sentence() string {
	if r.Address == "" {
		return r.Operation + ": " + r.Reason
	}
	return r.Operation + " " + r.Address + ": " + r.Reason
}

// reasoned is an error from the caller's HTTP service that says, without
// anything secret, why a request did not happen.
type reasoned interface{ RefusalReason() string }

const maxRefusalAddressBytes = 160

// printableAddress keeps a module-chosen address short and on one line.
func printableAddress(address string) string {
	address = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, address)
	if len(address) > maxRefusalAddressBytes {
		address = strings.ToValidUTF8(address[:maxRefusalAddressBytes], "") + "…"
	}
	return address
}

// refuseAt is refuse, and tells the call's Invocation what was refused.
func (s *sandbox) refuseAt(ctx context.Context, operation, address string, err error) uint32 {
	notGranted := errors.Is(err, errDenied)
	var reason string
	var own reasoned
	switch {
	case errors.Is(err, errReadOnly):
		reason = "a test or an unapproved load may only read"
	case errors.Is(err, errNeedsCleartextGrant):
		reason = "plain http needs a net.http grant that names this host and port"
	case notGranted:
		reason = "the grant of this module does not allow it"
	case errors.As(err, &own):
		reason = own.RefusalReason()
	case errors.Is(err, errBadGuestPointer):
		reason = "the module passed an address or a length outside its memory or above the limit"
	case errors.Is(err, errBadRequest):
		reason = "the request is not an http or https URL with a host and without credentials"
	case errors.Is(err, errResponseTooLarge):
		reason = fmt.Sprintf("limit reached: the response does not fit the module's buffer of at most %d bytes", maxHTTPResponseBytes)
	default:
		reason = "the operation failed on the host"
	}
	if inv := invocationFrom(ctx); inv != nil && inv.Refused != nil {
		inv.Refused(Refusal{Operation: operation, Address: printableAddress(address), Reason: reason, NotGranted: notGranted})
	}
	return s.refuse(err)
}

// note reports a refusal that was already counted, by the status it returned.
func (s *sandbox) note(ctx context.Context, operation, address string, status uint32) uint32 {
	reason, notGranted := "the operation failed on the host", status == denyCode
	if notGranted {
		reason = "the grant of this module does not allow it"
	}
	if inv := invocationFrom(ctx); inv != nil && inv.Refused != nil {
		inv.Refused(Refusal{Operation: operation, Address: printableAddress(address), Reason: reason, NotGranted: notGranted})
	}
	return status
}

// answered tells the call's Invocation that the other side refused a request.
func answered(inv *Invocation, operation, address string, status int) {
	if status >= 400 && inv.Refused != nil {
		inv.Refused(Refusal{Operation: operation, Address: printableAddress(address), Reason: fmt.Sprintf("the other side answered HTTP %d", status)})
	}
}
