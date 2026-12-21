// SPDX-License-Identifier: BUSL-1.1

// Package issuancerequest holds the lifecycle of a first-class issuance request
// (epic I3).
//
// The lifecycle lives here, as pure functions over strings, rather than in the
// store or the handler, because the interesting property is which transitions
// are ILLEGAL — and a rule enforced only by whichever handler happens to run is
// a rule that holds until somebody adds a second handler.
package issuancerequest

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/authz"
)

// ParseProfileBinding identifies the precise certificate rule reviewed at
// intake. A legacy bare name carries no version and must not be presented
// as evidence of a particular revision.
func ParseProfileBinding(binding string) (string, int, error) {
	binding = strings.TrimSpace(binding)
	if binding == "" {
		return "", 0, nil
	}
	name := binding
	version := 0
	if split := strings.LastIndex(binding, ":"); split > 0 {
		parsed, err := strconv.ParseInt(binding[split+1:], 10, 32)
		if err != nil || parsed <= 0 {
			return "", 0, fmt.Errorf("request profile %q must end in a positive version", binding)
		}
		name, version = strings.TrimSpace(binding[:split]), int(parsed)
	}
	if name == "" {
		return "", 0, errors.New("request profile name is empty")
	}
	return name, version, nil
}

// The states a request can be in.
//
// Approved and Issued are separate on purpose. Approval is a DECISION; issuance
// is an OUTCOME. Collapsing them would make a request whose issuance later
// failed — a signer outage, a policy refusal at mint time — look successfully
// fulfilled, and the requester would go looking for a certificate that does not
// exist.
const (
	StateRequested = "requested"
	StateApproved  = "approved"
	StateDenied    = "denied"
	StateExpired   = "expired"
	StateCancelled = "cancelled"
	StateIssued    = "issued"
)

// States is every legal state, in lifecycle order. Exported so the API, the
// console filter, and the OpenAPI enum all read from one list instead of three
// hand-copied ones that drift.
var States = []string{StateRequested, StateApproved, StateDenied, StateExpired, StateCancelled, StateIssued}

// Terminal reports whether a state accepts no further transitions.
//
// Approved is NOT terminal: the request still has to be issued, and treating it
// as finished is how an approved-but-never-minted request disappears from
// everyone's queue.
func Terminal(state string) bool {
	switch state {
	case StateDenied, StateExpired, StateCancelled, StateIssued:
		return true
	default:
		return false
	}
}

// legal maps each state to the states it may move to.
var legal = map[string][]string{
	StateRequested: {StateApproved, StateDenied, StateExpired, StateCancelled},
	// An approved request can still be canceled by its requester (they no
	// longer need it) and can still expire (nobody minted it in time). It can
	// NOT go back to requested: re-opening a decided request would let an
	// approval be silently reused for a different ask.
	StateApproved: {StateIssued, StateCancelled, StateExpired},
}

// Transition validates a state change and returns the new state.
//
// It refuses every transition out of a terminal state. That is the rule worth
// enforcing centrally: without it, a denied request could be approved by a
// second reviewer who did not notice, and the audit trail would show both.
func Transition(from, to string) (string, error) {
	if from == to {
		if from == StateApproved {
			return "", fmt.Errorf("%w: this request is already approved; any further approval its issuance needs is collected at the issuance step", ErrStateConflict)
		}
		return "", fmt.Errorf("%w: request is already %s", ErrStateConflict, from)
	}
	if Terminal(from) {
		return "", fmt.Errorf(
			"%w: %s is final and cannot become %s; re-deciding a closed request would "+
				"let a second reviewer overturn the first without either of them knowing", ErrStateConflict, from, to)
	}
	for _, allowed := range legal[from] {
		if allowed == to {
			return to, nil
		}
	}
	return "", fmt.Errorf("%w: %s cannot become %s", ErrStateConflict, from, to)
}

// ErrStateConflict marks a change the request's current state does not allow,
// such as a second approval of an approved request. It is the caller's
// conflict with the request's state (HTTP 409), not a server failure.
var ErrStateConflict = errors.New("issuancerequest")

// CanDecide reports whether a principal may approve or deny.
//
// Separation of duties: the requester is never their own approver. This is the
// same rule the dual-control gate applies to issuance, and a request lifecycle
// that did not enforce it would be a way around that gate — ask, approve
// yourself, and the certificate is minted with an approval record that looks
// legitimate.
func CanDecide(requester, principal string) error {
	if requester == "" || principal == "" {
		return fmt.Errorf("issuancerequest: both requester and approver must be known")
	}
	requesterIdentity, principalIdentity := requester, principal
	if owner, ok := authz.BundleRunPrincipal(requester); ok {
		requesterIdentity = owner
	}
	if owner, ok := authz.BundleRunPrincipal(principal); ok {
		principalIdentity = owner
	}
	if authz.SameApprovalPrincipal(requester, principal) || SameIdentity([]string{requesterIdentity}, []string{principalIdentity}) {
		return fmt.Errorf(
			"%w: %s opened this request and cannot decide it; self-approval would make "+
				"the approval record look legitimate while nobody independent ever looked", ErrRequesterCannotDecide, principal)
	}
	return nil
}

// ErrRequesterCannotDecide marks the separation-of-duties refusal: the
// principal deciding a request is the person who asked for it.
var ErrRequesterCannotDecide = errors.New("issuancerequest: the requester cannot decide their own request")

// SameIdentity reports whether two sets of identifiers name one person: any
// non-empty identifier of one equals one of the other, ignoring case and
// surrounding space (A225-L1). A request's requester can be recorded under
// another system's identifier (a ticket's requester email or display name)
// while its approver signs in under a login subject; the sets carry each
// side's subject with the email and display name its tenant member record
// holds, so the same person under two identifiers is still the same person.
func SameIdentity(requester, approver []string) bool {
	for _, r := range requester {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		for _, a := range approver {
			if strings.EqualFold(r, strings.TrimSpace(a)) {
				return true
			}
		}
	}
	return false
}
