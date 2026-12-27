// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

import "fmt"

// ClientRecordFailure is a validation record that the enrolling client, not
// this system, has to publish, and that could not be read.
type ClientRecordFailure struct {
	// Record is the name asked for; Target is what it is an alias of, if it is.
	Record string
	Target string
	Err    error
}

func (f *ClientRecordFailure) Error() string {
	if f.Err != nil {
		return f.Err.Error()
	}
	return "the client's validation record could not be read"
}

// Unwrap keeps the failure a challenge that could not be seen.
func (f *ClientRecordFailure) Unwrap() []error { return []error{ErrChallengeNotVisible, f.Err} }

func (f *ClientRecordFailure) words() (summary, remediation string) {
	where := f.Record
	summary = fmt.Sprintf("The client's TXT record at %s could not be read.", f.Record)
	if f.Target != "" {
		where = f.Target
		summary = fmt.Sprintf("The client's TXT record for %s could not be read: the name is an alias of %s.", f.Record, f.Target)
	}
	return summary, fmt.Sprintf("The ACME client publishes this record; trstctl did not. Check that the client, or the zone it delegates to, "+
		"put the TXT record at %s, and that the resolver validation asks (acme_validation.resolver, otherwise the system's) "+
		"is recursive, so that it follows an alias to its target.", where)
}
